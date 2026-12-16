// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_kasumi-kmi-device-label");

fn verify(schema: &[&str], release: &str, machine: &str, expected: &str, family: &str) {
    let output = Command::new(BIN)
        .env("PATH", "")
        .args(["--kernel-release", release, "--machine", machine])
        .args(schema)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(i32::from(expected != "known_catalog_label"))
    );
    let json = String::from_utf8(output.stdout).unwrap();
    let schema_number = schema.last().copied().unwrap_or("1");
    for field in [
        format!(r#""schema": {schema_number}"#),
        format!(r#""status": "{expected}""#),
        format!(r#""kernel_family": {family}"#),
        r#""runtime_load": "unmeasured""#.into(),
        r#""generation_compatibility": "unmeasured""#.into(),
        r#""package_check": "not_requested""#.into(),
    ] {
        assert!(json.contains(&field), "{field} absent from {json}");
    }
}

#[test]
fn v1_default_remains_unchanged() {
    verify(
        &[],
        "6.1.162-custom",
        "arm64",
        "unrecognized_kernel_release",
        "null",
    );
    verify(
        &[],
        "6.1.162-android14-11-abS928BXXS6EZK1",
        "aarch64",
        "known_catalog_label",
        r#""6.1""#,
    );
}

#[test]
fn v2_reports_missing_and_malformed_inputs_separately() {
    let v2 = ["--schema", "2"];
    for release in ["", " "] {
        verify(&v2, release, "arm64", "missing_kernel_release", "null");
    }
    for release in [
        "6.1",
        "6.1.162-",
        "6.1.162-vendor space",
        "6.1.162-android14-oops",
        "5.4.302-qgki-",
    ] {
        verify(&v2, release, "arm64", "malformed_kernel_release", "null");
    }
    verify(
        &v2,
        "6.1.162-android14-11",
        "",
        "missing_architecture",
        r#""6.1""#,
    );
}

#[test]
fn v2_catalog_lookup_is_not_runtime_evidence() {
    let v2 = ["--schema", "2"];
    for release in ["6.1.162", "6.1.162-vendor_arm64", "6.1.162+vendor"] {
        verify(&v2, release, "arm64", "no_recognized_kmi_label", r#""6.1""#);
    }
    verify(
        &v2,
        "5.4.302-qgki-g123",
        "arm64",
        "qgki_not_in_catalog",
        r#""5.4""#,
    );
    verify(
        &v2,
        "6.1.162-android14-11",
        "x86_64",
        "unsupported_architecture",
        r#""6.1""#,
    );
    verify(
        &v2,
        "6.1.162-android99-11",
        "arm64",
        "unsupported_kmi_target",
        r#""6.1""#,
    );
    verify(
        &v2,
        "6.1.162-android14-11-abS928BXXS6EZK1",
        "arm64",
        "known_catalog_label",
        r#""6.1""#,
    );
}
