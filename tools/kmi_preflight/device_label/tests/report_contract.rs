// SPDX-License-Identifier: Apache-2.0
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_kasumi-kmi-device-label");

struct Example<'a> {
    release: &'a str,
    machine: &'a str,
    family: &'a str,
    label: Option<&'a str>,
    generation: Option<u64>,
    status: &'a str,
    summary: &'a str,
}

fn verify(example: &Example<'_>, schema: u8) {
    let ok = example.status == "known_catalog_label";
    for format in ["json", "text"] {
        let args = [
            "--kernel-release",
            example.release,
            "--machine",
            example.machine,
            "--schema",
            if schema == 1 { "1" } else { "2" },
            "--format",
            format,
        ];
        let result = Command::new(BIN)
            .env("PATH", "")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(i32::from(!ok)));
        assert!(result.stderr.is_empty());
        let actual = String::from_utf8(result.stdout).unwrap();
        let generation = example.generation.map(|n| n.to_string());
        let expected = if format == "text" {
            format!(
                "Kasumi Next | Offline kernel label check\nResult: {}\nKernel family: {}\nDevice KMI: {}\nDevice generation: {}\n\nPackage check: not requested. Device load: unmeasured.\n",
                example.summary,
                example.family,
                example.label.unwrap_or("unmeasured"),
                generation.as_deref().unwrap_or("unmeasured")
            )
        } else {
            let label = example
                .label
                .map_or_else(|| "null".into(), |s| format!("\"{s}\""));
            format!(
                "{{\n  \"schema\": {schema},\n  \"kind\": \"kasumi-kmi-device-label\",\n  \"kernel_kmi\": {label},\n  \"kernel_generation\": {},\n  \"kernel_family\": \"{}\",\n  \"status\": \"{}\",\n  \"package_check\": \"not_requested\",\n  \"generation_compatibility\": \"unmeasured\",\n  \"runtime_load\": \"unmeasured\"\n}}\n",
                generation.as_deref().unwrap_or("null"), example.family, example.status
            )
        };
        assert_eq!(
            actual, expected,
            "{} / {} / {format}",
            example.release, example.machine
        );
    }
}

#[test]
fn guide_example_is_a_label_match_not_compatibility_proof() {
    let example = Example {
        release: "6.12.97-android16-7-g49288a0ab172-dirty-4k",
        machine: "aarch64",
        family: "6.12",
        label: Some("android16-6.12"),
        generation: Some(7),
        status: "known_catalog_label",
        summary: "KMI label listed in the package catalog",
    };
    verify(&example, 1);
    verify(&example, 2);
}

#[test]
fn catalog_examples_remain_unmeasured_even_with_known_generation() {
    for (version, android, family, label) in [
        ("5.10.201", 12, "5.10", "android12-5.10"),
        ("5.10.201", 13, "5.10", "android13-5.10"),
        ("5.15.100", 13, "5.15", "android13-5.15"),
        ("5.15.100", 14, "5.15", "android14-5.15"),
        ("6.1.162", 14, "6.1", "android14-6.1"),
        ("6.6.30", 15, "6.6", "android15-6.6"),
        ("6.12.97", 16, "6.12", "android16-6.12"),
        ("6.18.3", 17, "6.18", "android17-6.18"),
    ] {
        let release = format!("{version}-android{android}-9999999999-synthetic");
        let example = Example {
            release: &release,
            machine: "arm64",
            family,
            label: Some(label),
            generation: Some(9_999_999_999),
            status: "known_catalog_label",
            summary: "KMI label listed in the package catalog",
        };
        verify(&example, 1);
        verify(&example, 2);
    }
}

#[test]
fn architecture_qgki_and_future_catalog_results_also_claim_nothing_about_load() {
    for example in [
        Example {
            release: "6.1.162-android14-11-synthetic",
            machine: "x86_64",
            family: "6.1",
            label: Some("android14-6.1"),
            generation: Some(11),
            status: "unsupported_architecture",
            summary: "unsupported architecture",
        },
        Example {
            release: "5.4.302-qgki-synthetic",
            machine: "arm64",
            family: "5.4",
            label: None,
            generation: None,
            status: "qgki_not_in_catalog",
            summary: "QGKI label not in the package catalog",
        },
        Example {
            release: "6.12.97-android99-1-synthetic",
            machine: "aarch64",
            family: "6.12",
            label: Some("android99-6.12"),
            generation: Some(1),
            status: "unsupported_kmi_target",
            summary: "unsupported kmi target",
        },
    ] {
        verify(&example, 1);
        verify(&example, 2);
    }
}
