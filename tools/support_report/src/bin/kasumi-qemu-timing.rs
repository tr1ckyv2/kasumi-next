// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use kasumi_support_report::json::{self, Object};
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{self, ExitCode},
};

const TARGET: &str = "stock-arm64-qemu";
const MAX_BYTES: u64 = 64 * 1024;
const MAX_FILES: usize = 1024;
const MIN_P95: usize = 20;
const CHECKS: [&str; 5] = [
    "guest_init",
    "fixture_read",
    "guest_end",
    "clean_shutdown",
    "kernel_fault_scan",
];
const USAGE: &str = "Usage: kasumi-qemu-timing --label LABEL [--output FILE] REPORT...";

fn text<'a>(obj: &'a Object, key: &str) -> Option<&'a str> {
    obj.get(key)?.string().ok()
}

fn report(path: &Path, raw: &mut Vec<u8>) -> Result<Option<i64>, &'static str> {
    if !fs::metadata(path)
        .map_err(|_| "unreadable report")?
        .is_file()
    {
        return Err("report must be a regular file");
    }
    raw.clear();
    File::open(path)
        .map_err(|_| "unreadable report")?
        .take(MAX_BYTES + 1)
        .read_to_end(raw)
        .map_err(|_| "unreadable report")?;
    let value = json::parse(raw).map_err(|_| "invalid or oversized JSON report")?;
    let obj = value.object().map_err(|_| "unrecognized report type")?;
    if obj.get("schema").and_then(|v| v.integer().ok()) != Some(1)
        || text(obj, "target") != Some(TARGET)
        || text(obj, "kasumi_runtime") != Some("unmeasured")
    {
        return Err("unrecognized or mixed report type");
    }
    if text(obj, "status") == Some("failed") {
        return Ok(None);
    }
    let invalid = "successful run lacks complete timing evidence";
    if text(obj, "status") != Some("passed") {
        return Err(invalid);
    }
    let check = obj
        .get("checks")
        .and_then(|v| v.object().ok())
        .ok_or(invalid)?;
    if check.len() != CHECKS.len() || CHECKS.iter().any(|k| text(check, k) != Some("passed")) {
        return Err(invalid);
    }
    let duration = obj
        .get("qemu_wall_ms")
        .and_then(|v| v.integer().ok())
        .filter(|&ms| ms >= 0)
        .ok_or(invalid)?;
    Ok(Some(duration))
}

fn quote(value: &str) -> String {
    let mut encoded = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => encoded.push_str("\\\""),
            '\\' => encoded.push_str("\\\\"),
            '\u{0}'..='\u{1f}' => write!(encoded, "\\u{:04x}", u32::from(c)).unwrap(),
            _ => encoded.push(c),
        }
    }
    encoded.push('"');
    encoded
}

fn summarize(label: &str, mut times: Vec<i64>, failed: usize) -> String {
    let n = times.len();
    let median = if n == 0 {
        "null".to_owned()
    } else {
        let (lower, middle, _) = times.select_nth_unstable(n / 2);
        if n % 2 == 0 {
            let other = lower.iter().copied().max().expect("even nonempty sample");
            let doubled = i128::from(other) + i128::from(*middle);
            format!("{}.{}", doubled / 2, if doubled % 2 == 0 { 0 } else { 5 })
        } else {
            middle.to_string()
        }
    };
    let p95 = if n >= MIN_P95 {
        let rank = (95 * n + 99) / 100 - 1;
        let first_high = n / 2 + 1;
        // Only the upper partition can contain this rank at n >= MIN_P95.
        times[first_high..]
            .select_nth_unstable(rank - first_high)
            .1
            .to_string()
    } else {
        "null".to_owned()
    };
    format!(
        "{{\n  \"schema\": 1,\n  \"target\": \"{TARGET}\",\n  \"label\": {},\n  \"metric\": \"qemu_host_wall_ms\",\n  \"samples_passed\": {n},\n  \"samples_failed\": {failed},\n  \"p50_ms\": {median},\n  \"p95_ms\": {p95},\n  \"p95_min_samples\": {MIN_P95},\n  \"kasumi_runtime\": \"unmeasured\"\n}}\n",
        quote(label),
    )
}

fn write_new_contents(path: &Path, data: &[u8]) -> Result<(), &'static str> {
    let name = path.file_name().ok_or("invalid output name")?;
    let mut temporary = OsString::from(".");
    temporary.push(name);
    temporary.push(format!(".{}.tmp", process::id()));
    let temporary = path.with_file_name(temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|_| "cannot stage output")?;
    let result = file.write_all(data);
    drop(file);
    if result.and_then(|_| fs::rename(&temporary, path)).is_err() {
        let _ = fs::remove_file(&temporary);
        return Err("cannot publish output");
    }
    Ok(())
}

fn execute() -> Result<u8, &'static str> {
    let mut args = env::args_os().skip(1);
    let mut label = None;
    let mut output: Option<PathBuf> = None;
    let mut files = BTreeSet::new();
    let mut positionals = false;
    while let Some(arg) = args.next() {
        if !positionals && arg == "--help" {
            println!("{USAGE}");
            return Ok(0);
        } else if !positionals && arg == "--" {
            positionals = true;
        } else if !positionals && arg == "--label" && label.is_none() {
            label = Some(
                args.next()
                    .and_then(|a| a.into_string().ok())
                    .ok_or(USAGE)?,
            );
        } else if !positionals && arg == "--output" && output.is_none() {
            output = Some(args.next().ok_or(USAGE)?.into());
        } else {
            if !positionals && arg.to_string_lossy().starts_with('-') {
                return Err(USAGE);
            }
            if files.len() == MAX_FILES {
                return Err("too many reports");
            }
            let path = fs::canonicalize(arg).map_err(|_| "unreadable report")?;
            if !files.insert(path) {
                return Err("the same input file was provided more than once");
            }
        }
    }
    let label = label.ok_or(USAGE)?;
    if files.is_empty() {
        return Err(USAGE);
    }
    if output
        .as_ref()
        .and_then(|path| fs::canonicalize(path).ok())
        .map_or(false, |path| files.contains(&path))
    {
        return Err("summary cannot overwrite an input report");
    }
    let mut times = Vec::with_capacity(files.len());
    let mut failed = 0;
    let mut raw = Vec::new();
    for path in files {
        match report(&path, &mut raw)? {
            Some(ms) => times.push(ms),
            None => failed += 1,
        }
    }
    let result = summarize(&label, times, failed);
    if let Some(path) = output {
        write_new_contents(&path, result.as_bytes())?;
    } else {
        std::io::stdout()
            .lock()
            .write_all(result.as_bytes())
            .map_err(|_| "cannot write stdout")?;
    }
    Ok(u8::from(failed > 0))
}

fn main() -> ExitCode {
    match execute() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("Cannot summarize QEMU reports: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_selection_matches_sorted_reference() {
        let mut seed = 12345_u64;
        for n in 0..=MAX_FILES {
            let mut samples: Vec<_> = (0..n)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    ((seed >> 32) % 1000) as i64
                })
                .collect();
            if n == 2 {
                samples = vec![i64::MAX, i64::MAX - 1];
            }
            let actual = summarize("fixture", samples.clone(), 0);
            samples.sort_unstable();
            let p50 = if n == 0 {
                "null".to_owned()
            } else if n % 2 == 0 {
                let twice = i128::from(samples[n / 2 - 1]) + i128::from(samples[n / 2]);
                format!("{}.{}", twice / 2, if twice % 2 == 0 { 0 } else { 5 })
            } else {
                samples[n / 2].to_string()
            };
            let p95 = if n < MIN_P95 {
                "null".to_owned()
            } else {
                samples[(95 * n + 99) / 100 - 1].to_string()
            };
            assert!(actual.contains(&format!("\"p50_ms\": {p50},")), "n={n}");
            assert!(actual.contains(&format!("\"p95_ms\": {p95},")), "n={n}");
        }
    }
}
