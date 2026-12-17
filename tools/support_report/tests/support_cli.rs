// SPDX-License-Identifier: Apache-2.0
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

const DEVICE: &str = r#"{"schema":1,"runtime_load":"unmeasured","status":"candidate_found","kernel_kmi":"android16-6.12","label_match":"passed","elf_header":"passed","expected_member":"PRIVATE-member"}"#;
const GUEST: &str = r#"{"schema":1,"target":"stock-arm64-qemu","status":"failed","kasumi_runtime":"unmeasured","reason":"PRIVATE-reason","checks":{"guest_init":"passed","fixture_read":"passed","guest_end":"unmeasured","clean_shutdown":"failed","kernel_fault_scan":"passed"}}"#;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kasumi-report-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let file = self.0.join(name);
        fs::write(&file, bytes).unwrap();
        file
    }

    fn run(&self, fmt: &str, inputs: &[(&str, &Path)]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_kasumi-support-report"));
        child
            .env_clear()
            .env("PATH", &self.0)
            .args(["--format", fmt]);
        for (flag, path) in inputs {
            child.arg(flag).arg(path);
        }
        child.output().unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn combined_report_preserves_offline_verdicts_without_raw_evidence() {
    let fx = Fixture::new();
    let device = fx.write("PRIVATE-package", DEVICE);
    let guest = fx.write("PRIVATE-guest", GUEST);
    let inputs = [("--kmi", device.as_path()), ("--qemu", guest.as_path())];

    for fmt in ["json", "text"] {
        let out = fx.run(fmt, &inputs);
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        let output = String::from_utf8(out.stdout).unwrap();
        assert!(!output.contains("PRIVATE"));
        let expected = if fmt == "json" {
            [
                "\"evidence\":\"supplied_offline_reports\"",
                "\"kmi\":\"android16-6.12\"",
                "\"stock_arm64_qemu\":{\"status\":\"failed\"",
                "\"android_device_compatibility\":\"unmeasured\"",
            ]
        } else {
            [
                "Package (device label) (android16-6.12): candidate_found",
                "Stock ARM64 QEMU: failed",
                "  clean_shutdown: failed",
                "Kasumi runtime and Android device compatibility: unmeasured",
            ]
        };
        for value in expected {
            assert!(output.contains(value), "{fmt}: {value} missing");
        }
    }
}

#[test]
fn exact_input_limit_and_invalid_reports_do_not_return_partial_output() {
    let fx = Fixture::new();
    let guest = fx.write("PRIVATE-guest", GUEST);
    let mut at_limit = DEVICE.as_bytes().to_vec();
    at_limit.resize(65_536, b' ');
    let file = fx.write("PRIVATE-package", &at_limit);
    let inputs = [("--qemu", guest.as_path()), ("--kmi", file.as_path())];
    assert!(fx.run("json", &inputs).status.success());

    let mut oversized = at_limit;
    oversized.push(b' ');
    for invalid in [
        oversized.as_slice(),
        br#"{"schema":1,"schema":1}"#,
        br#"{"schema":1,"private":{"k":1,"\u006b":2}}"#,
        br#"{"schema":1,"PRIVATE":"\ud800"}"#,
        b"\xff",
    ] {
        fs::write(&file, invalid).unwrap();
        for fmt in ["json", "text"] {
            let out = fx.run(fmt, &inputs);
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
            assert_eq!(out.stderr, b"Cannot summarize invalid package report.\n");
        }
    }
}
