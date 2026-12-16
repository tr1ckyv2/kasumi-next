// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use kasumi_support_report::json::{self, Object, Result, Value};
use std::{
    collections::BTreeMap, env, ffi::OsString, fmt::Write, fs, io::Read, path::Path,
    process::ExitCode,
};

const MAX_BYTES: usize = 64 * 1024;
const ROWS: [&str; 7] = [
    "candidate_found",
    "asset_missing",
    "ambiguous_asset",
    "invalid_elf_header",
    "asset_size_limit",
    "asset_integrity_failed",
    "asset_unreadable",
];
const DEVICE_OTHER: [&str; 5] = [
    "unrecognized_kernel_release",
    "unsupported_architecture",
    "unsupported_kmi_target",
    "package_sha256_size_limit",
    "package_sha256_mismatch",
];
const QEMU: [&str; 5] = [
    "guest_init",
    "fixture_read",
    "guest_end",
    "clean_shutdown",
    "kernel_fault_scan",
];

fn load(path: &Path) -> Result<Value> {
    if !fs::metadata(path).map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // Prevent blocking if a local path is switched to a FIFO after metadata().
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x800); // O_NONBLOCK for the supported Linux/Android architectures.
    }
    let file = options.open(path).map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > MAX_BYTES {
        return Err(());
    }
    let parsed = json::parse(&raw)?;
    if parsed.object()?.get("schema").ok_or(())?.integer()? != 1 {
        return Err(());
    }
    Ok(parsed)
}

fn string<'a>(v: &'a Object, k: &str) -> Result<&'a str> {
    v.get(k).ok_or(())?.string()
}
fn valid_kmi(label: &str) -> bool {
    let digits = |s: &str| (1..=3).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    let Some((android, family)) = label
        .strip_prefix("android")
        .and_then(|s| s.split_once('-'))
    else {
        return false;
    };
    let Some((major, minor)) = family.split_once('.') else {
        return false;
    };
    digits(android) && digits(major) && digits(minor)
}

struct Checks<'a>(Vec<(&'static str, &'a str)>);
impl<'a> Checks<'a> {
    fn add(&mut self, data: &'a Object, names: &[&'static str], required: bool) -> Result<()> {
        for &key in names {
            let value = match data.get(key) {
                Some(v) => v.string()?,
                None if !required => "unmeasured",
                None => return Err(()),
            };
            if !matches!(value, "passed" | "failed" | "unmeasured") {
                return Err(());
            }
            self.0.push((key, value));
        }
        Ok(())
    }
    fn json(&self) -> String {
        self.0
            .iter()
            .map(|(key, value)| format!("\"{key}\":\"{value}\""))
            .collect::<Vec<_>>()
            .join(",")
    }
    fn text(&self, out: &mut String) {
        for (key, result) in &self.0 {
            let _ = writeln!(out, "  {key}: {result}");
        }
    }
}

enum Package<'a> {
    Device {
        kmi: Option<&'a str>,
        status: &'a str,
        checks: Checks<'a>,
    },
    Matrix {
        status: &'a str,
        counts: [usize; 7],
        checks: Checks<'a>,
        attention: BTreeMap<&'a str, &'a str>,
    },
}
impl<'a> Package<'a> {
    fn read(data: &'a Object) -> Result<Self> {
        if string(data, "runtime_load")? != "unmeasured" {
            return Err(());
        }
        let status = string(data, "status")?;
        let mut checks = Checks(Vec::new());
        checks.add(data, &["package_sha256_check", "vermagic_check"], false)?;
        match data.get("kind") {
            Some(Value::String(s)) if s == "kasumi-kmi-package-matrix" => {
                let mut counts = [0; 7];
                let totals = data.get("counts").ok_or(())?.object()?;
                for (i, key) in ROWS.iter().enumerate() {
                    let total = totals.get(*key).map_or(Ok(0), Value::integer)?;
                    if !(0..=256).contains(&total) {
                        return Err(());
                    }
                    counts[i] = total as usize;
                }
                let rows = data.get("targets").ok_or(())?.array()?;
                if !(1..=256).contains(&rows.len()) {
                    return Err(());
                }
                let mut derived = [0; 7];
                let mut attention = BTreeMap::new();
                for row in rows {
                    let row = row.object()?;
                    let label = string(row, "kernel_kmi")?;
                    let state = string(row, "status")?;
                    if !valid_kmi(label) || attention.insert(label, state).is_some() {
                        return Err(());
                    }
                    derived[ROWS.iter().position(|&r| state == r).ok_or(())?] += 1;
                }
                attention.retain(|_, state| *state != "candidate_found");
                let expected = if attention.is_empty() {
                    "matrix_complete"
                } else {
                    "matrix_incomplete"
                };
                if derived != counts || status != expected {
                    return Err(());
                }
                Ok(Self::Matrix {
                    status,
                    counts,
                    checks,
                    attention,
                })
            }
            None | Some(Value::Null) => {
                if !ROWS.contains(&status) && !DEVICE_OTHER.contains(&status) {
                    return Err(());
                }
                let kmi = match data.get("kernel_kmi") {
                    None | Some(Value::Null) => None,
                    Some(value) => Some(value.string()?)
                        .filter(|s| valid_kmi(s))
                        .ok_or(())?
                        .into(),
                };
                checks.add(data, &["label_match", "elf_header", "crc_integrity"], false)?;
                if status == "candidate_found"
                    && (kmi.is_none() || checks.0[2].1 != "passed" || checks.0[3].1 != "passed")
                {
                    return Err(());
                }
                Ok(Self::Device {
                    kmi,
                    status,
                    checks,
                })
            }
            _ => Err(()),
        }
    }
    fn json(&self) -> String {
        // All downstream strings are validated ASCII labels or fixed enums.
        match self {
            Self::Device { kmi, status, checks } => format!("{{\"scope\":\"device_label\",\"status\":\"{status}\",\"kmi\":{},\"checks\":{{{}}}}}",
                kmi.map_or_else(|| "null".into(), |s| format!("\"{s}\"")), checks.json()),
            Self::Matrix { status, counts, checks, attention } => format!("{{\"scope\":\"matrix\",\"status\":\"{status}\",\"counts\":{{{}}},\"checks\":{{{}}},\"attention\":[{}]}}",
                ROWS.iter().zip(counts).map(|(key,value)| format!("\"{key}\":{value}")).collect::<Vec<_>>().join(","),
                checks.json(), attention.iter().map(|(kmi, state)| format!("{{\"kmi\":\"{kmi}\",\"status\":\"{state}\"}}")).collect::<Vec<_>>().join(",")),
        }
    }
    fn text(&self, out: &mut String) {
        match self {
            Self::Device {
                kmi,
                status,
                checks,
            } => {
                let kmi = kmi.map_or_else(String::new, |kmi| format!(" ({kmi})"));
                let _ = writeln!(out, "Package (device label){kmi}: {status}");
                checks.text(out);
            }
            Self::Matrix {
                status,
                counts,
                checks,
                attention,
            } => {
                let _ = writeln!(out, "Package (matrix): {status}");
                for (key, value) in ROWS.iter().zip(counts) {
                    if *value != 0 {
                        let _ = writeln!(out, "  {key}: {value}");
                    }
                }
                checks.text(out);
                for (kmi, state) in attention {
                    let _ = writeln!(out, "  {kmi}: {state}");
                }
            }
        }
    }
}

fn qemu(data: &Object) -> Result<(&str, Checks<'_>)> {
    if string(data, "target")? != "stock-arm64-qemu"
        || string(data, "kasumi_runtime")? != "unmeasured"
    {
        return Err(());
    }
    let status = string(data, "status")?;
    if !matches!(status, "passed" | "failed") {
        return Err(());
    }
    let mut checks = Checks(Vec::new());
    checks.add(data.get("checks").ok_or(())?.object()?, &QEMU, true)?;
    if status == "passed" && checks.0.iter().any(|(_, value)| *value != "passed") {
        return Err(());
    }
    Ok((status, checks))
}

const USAGE: &str =
    "Usage: kasumi-support-report [--kmi REPORT] [--qemu REPORT] [--format json|text]";

fn run() -> std::result::Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let (mut pkg, mut guest, mut format) = (None, None, None);
    while let Some(arg) = args.next() {
        let arg = arg.to_str().ok_or(USAGE)?;
        if matches!(arg, "--help" | "-h") {
            println!("{USAGE}");
            return Ok(());
        }
        let (key, value) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(OsString::from(v))));
        let slot = match key {
            "--kmi" => &mut pkg,
            "--qemu" => &mut guest,
            "--format" => &mut format,
            _ => return Err(USAGE),
        };
        *slot = Some(
            value
                .or_else(|| {
                    args.next()
                        .filter(|value| !value.to_string_lossy().starts_with('-'))
                })
                .ok_or(USAGE)?,
        );
    }
    if pkg.is_none() && guest.is_none() {
        return Err(USAGE);
    }
    let as_json = match format.as_deref().and_then(|s| s.to_str()) {
        Some("json") => true,
        Some("text") => false,
        None if format.is_none() => false,
        _ => return Err(USAGE),
    };
    let bad_pkg = "Cannot summarize invalid package report.";
    let bad_guest = "Cannot summarize invalid stock_arm64_qemu report.";
    let pkg = pkg
        .map(|p| load(Path::new(&p)))
        .transpose()
        .map_err(|_| bad_pkg)?;
    let guest = guest
        .map(|p| load(Path::new(&p)))
        .transpose()
        .map_err(|_| bad_guest)?;
    let pkg = pkg
        .as_ref()
        .map(|v| Package::read(v.object()?))
        .transpose()
        .map_err(|_| bad_pkg)?;
    let guest = guest
        .as_ref()
        .map(|v| qemu(v.object()?))
        .transpose()
        .map_err(|_| bad_guest)?;
    if as_json {
        println!("{{\"schema\":1,\"evidence\":\"supplied_offline_reports\",\"package\":{},\"stock_arm64_qemu\":{},\"kasumi_runtime\":\"unmeasured\",\"android_device_compatibility\":\"unmeasured\"}}",
            pkg.as_ref().map_or_else(|| "null".into(), Package::json),
            guest.as_ref().map_or_else(|| "null".into(), |(s,c)| format!("{{\"status\":\"{s}\",\"checks\":{{{}}}}}", c.json())));
    } else {
        let mut out = String::from("Kasumi Next | Offline support summary\n\n");
        if let Some(pkg) = pkg {
            pkg.text(&mut out);
        } else {
            out.push_str("Package checks: not supplied\n");
        }
        if let Some((status, checks)) = guest {
            let _ = writeln!(out, "Stock ARM64 QEMU: {status}");
            checks.text(&mut out);
        } else {
            out.push_str("Stock ARM64 QEMU: not supplied\n");
        }
        print!("{out}\nKasumi runtime and Android device compatibility: unmeasured\nSupplied reports are not authenticated by this tool.\n");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
