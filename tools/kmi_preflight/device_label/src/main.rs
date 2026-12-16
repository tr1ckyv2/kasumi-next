// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use kasumi_kmi_device_label::catalog;
use std::{env, process::ExitCode};
const CATALOG: &str = include_str!("../../kmi_targets.json");

fn trim(input: &str) -> &str {
    input.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

fn digits(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

fn family(version: &str) -> Option<&str> {
    let (family, patch) = version.rsplit_once('.')?;
    let (major, minor) = family.split_once('.')?;
    (digits(major, 1, 3) && digits(minor, 1, 3) && digits(patch, 1, 6)).then_some(family)
}

#[derive(Debug, PartialEq, Eq)]
struct Report<'a> {
    family: Option<&'a str>,
    kmi: Option<String>,
    generation: Option<u64>,
    status: &'static str,
}

fn suffix_ok(suffix: &str) -> bool {
    suffix
        .bytes()
        .all(|b| matches!(b, b'+' | b'.' | b'_' | b'-') || b.is_ascii_alphanumeric())
}

fn classify<'a>(release: &'a str, machine: &str, targets: &[&str]) -> Report<'a> {
    let unrecognized = Report {
        family: None,
        kmi: None,
        generation: None,
        status: "unrecognized_kernel_release",
    };
    let release = trim(release);
    let arm64 = trim(machine).eq_ignore_ascii_case("arm64")
        || trim(machine).eq_ignore_ascii_case("aarch64");
    let Some((version, label)) = release.split_once('-') else {
        return unrecognized;
    };
    let Some(family) = family(version) else {
        return unrecognized;
    };
    if let Some(suffix) = label.strip_prefix("qgki") {
        if suffix.is_empty()
            || (suffix.starts_with(['-', '+']) && suffix.len() > 1 && suffix_ok(&suffix[1..]))
        {
            return Report {
                family: Some(family),
                status: if arm64 {
                    "qgki_not_in_catalog"
                } else {
                    "unsupported_architecture"
                },
                ..unrecognized
            };
        }
    }
    let Some((android, build)) = label
        .strip_prefix("android")
        .and_then(|s| s.split_once('-'))
    else {
        return unrecognized;
    };
    let end = build.find(['-', '+']).unwrap_or(build.len());
    let (generation, suffix) = build.split_at(end);
    if !digits(android, 1, 3) || !digits(generation, 1, 10) || !suffix_ok(suffix) {
        return unrecognized;
    }
    let kmi = format!("android{android}-{family}");
    let status = if !arm64 {
        "unsupported_architecture"
    } else if targets.binary_search(&kmi.as_str()).is_ok() {
        "known_catalog_label"
    } else {
        "unsupported_kmi_target"
    };
    Report {
        family: Some(family),
        kmi: Some(kmi),
        generation: generation.parse().ok(),
        status,
    }
}

fn classify_detailed<'a>(release: &'a str, machine: &str, targets: &[&str]) -> Report<'a> {
    let mut report = classify(release, machine, targets);
    let release = trim(release);
    if release.is_empty() {
        report.status = "missing_kernel_release";
    } else if report.status == "unrecognized_kernel_release" {
        let (version, suffix) = release
            .split_once(['-', '+'])
            .map_or((release, None), |(v, s)| (v, Some(s)));
        let vendor_suffix = suffix.map_or(true, |s| {
            !s.starts_with("android")
                && !s.starts_with("qgki")
                && suffix_ok(s)
                && s.bytes().any(|b| b.is_ascii_alphanumeric())
        });
        if let Some(family) = family(version).filter(|_| vendor_suffix) {
            report.family = Some(family);
            report.status = "no_recognized_kmi_label";
        } else {
            report.status = "malformed_kernel_release";
        }
    }
    if trim(machine).is_empty()
        && matches!(
            report.status,
            "unsupported_architecture" | "no_recognized_kmi_label"
        )
    {
        report.status = "missing_architecture";
    }
    report
}

fn print_report(report: &Report<'_>, text: bool, schema: u8) {
    let generation = report.generation.map(|n| n.to_string());
    if text {
        let status = match report.status {
            "known_catalog_label" => "KMI label listed in the package catalog".into(),
            "qgki_not_in_catalog" => "QGKI label not in the package catalog".into(),
            other => other.replace('_', " "),
        };
        println!("Kasumi Next | Offline kernel label check\nResult: {status}\nKernel family: {}\nDevice KMI: {}\nDevice generation: {}\n\nPackage check: not requested. Device load: unmeasured.",
            report.family.unwrap_or("unmeasured"), report.kmi.as_deref().unwrap_or("unmeasured"),
            generation.as_deref().unwrap_or("unmeasured"));
    } else {
        // Family, KMI and statuses come only from validated ASCII tokens.
        let quoted = |s: Option<&str>| s.map_or_else(|| "null".into(), |s| format!("\"{s}\""));
        println!("{{\n  \"schema\": {schema},\n  \"kind\": \"kasumi-kmi-device-label\",\n  \"kernel_kmi\": {},\n  \"kernel_generation\": {},\n  \"kernel_family\": {},\n  \"status\": \"{}\",\n  \"package_check\": \"not_requested\",\n  \"generation_compatibility\": \"unmeasured\",\n  \"runtime_load\": \"unmeasured\"\n}}",
            quoted(report.kmi.as_deref()), generation.as_deref().unwrap_or("null"),
            quoted(report.family), report.status);
    }
}

const USAGE: &str = "Usage: kasumi-kmi-device-label --kernel-release RELEASE --machine MACHINE [--format json|text] [--schema 1|2]";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (mut release, mut machine, mut format, mut schema) = (None, None, None, None);
    let invalid = || {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    };
    while let Some(arg) = args.next() {
        let Ok(arg) = arg.into_string() else {
            return invalid();
        };
        if matches!(arg.as_str(), "--help" | "-h") {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        let (key, supplied) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
        let slot = match key {
            "--kernel-release" => &mut release,
            "--machine" => &mut machine,
            "--format" => &mut format,
            "--schema" => &mut schema,
            _ => return invalid(),
        };
        let value = supplied.or_else(|| {
            args.next()?
                .into_string()
                .ok()
                .filter(|s| !s.starts_with('-'))
        });
        let Some(value) = value else { return invalid() };
        *slot = Some(value);
    }
    let (Some(release), Some(machine)) = (release, machine) else {
        return invalid();
    };
    let output = match format.as_deref().unwrap_or("json") {
        "json" => false,
        "text" => true,
        _ => return invalid(),
    };
    let Some(targets) = catalog(CATALOG) else {
        eprintln!("Invalid local KMI target catalog.");
        return ExitCode::from(2);
    };
    let (report, schema) = match schema.as_deref().unwrap_or("1") {
        "1" => (classify(&release, &machine, &targets), 1),
        "2" => (classify_detailed(&release, &machine, &targets), 2),
        _ => return invalid(),
    };
    print_report(&report, output, schema);
    ExitCode::from(u8::from(report.status != "known_catalog_label"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_rejects_invalid_shapes_and_duplicates() {
        assert!(!catalog(CATALOG).unwrap().is_empty());
        for input in [
            r#"{"schema":2,"targets":["android14-6.1"]}"#,
            r#"{"schema":1,"targets":["android14-6.1","android14-6.1"]}"#,
            r#"{"schema":1,"targets":["android16-6.12","android14-6.1"]}"#,
            r#"{"schema":1,"targets":[]}"#,
            r#"{"schema":1,"targets":["android14-6.1"],"extra":0}"#,
        ] {
            assert!(catalog(input).is_none(), "{input}");
        }
    }

    #[test]
    fn device_families_have_distinct_status() {
        let targets = catalog(CATALOG).unwrap();
        assert_eq!(
            classify(" 6.12.97-android16-0007+ ", "AARCH64", &targets).generation,
            Some(7)
        );
        assert_eq!(
            classify("5.4.302-qgki-g123", "arm64", &targets).status,
            "qgki_not_in_catalog"
        );
        assert_eq!(
            classify("5.4.302-qgki-", "arm64", &targets).status,
            "unrecognized_kernel_release"
        );
        assert_eq!(
            classify("6.12.97-android16-0007", "x86_64", &targets).status,
            "unsupported_architecture"
        );
        assert_eq!(
            classify("5.4.302-android12-1", "arm64", &targets).status,
            "unsupported_kmi_target"
        );
    }
}
