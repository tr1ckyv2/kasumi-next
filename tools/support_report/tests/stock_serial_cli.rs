// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use kasumi_support_report::json::{parse, Value};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::SystemTime,
};

const CLEAN: &str = "KSN-SMOKE BEGIN\nKSN-SMOKE PASS fixture-read\nKSN-SMOKE END";
const MARKER_ERROR: &str = "missing, failed, repeated, or out-of-order guest checks";
const KERNEL_FAULT: &str = "kernel fault in serial output";

struct Log {
    dir: PathBuf,
    path: PathBuf,
}
impl Log {
    fn new() -> Self {
        let nanos = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let dir =
            std::env::temp_dir().join(format!("kasumi-serial-{}-{nanos}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("PRIVATE_SERIAL");
        Self { dir, path }
    }
    fn command() -> Command {
        Command::new(env!("CARGO_BIN_EXE_kasumi-qemu-serial"))
    }
    fn run(&self, code: &str, timeout: bool) -> Output {
        let mut cmd = Self::command();
        cmd.arg("--log")
            .arg(&self.path)
            .args(["--returncode", code, "--elapsed-ms", "420"]);
        if timeout {
            cmd.arg("--timed-out");
        }
        cmd.output().unwrap()
    }
    fn check(&self, data: &[u8], reason: Option<&str>) -> Value {
        fs::write(&self.path, data).unwrap();
        report(self.run("0", false), reason, Some(420))
    }
}
impl Drop for Log {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn report(result: Output, reason: Option<&str>, elapsed: Option<i64>) -> Value {
    assert_eq!(
        result.status.code(),
        Some(i32::from(reason.is_some())),
        "{result:?}"
    );
    let report = parse(&result.stdout).unwrap();
    let root = report.object().unwrap();
    assert_eq!(root.len(), 7);
    assert_eq!(root["schema"].integer().unwrap(), 1);
    assert_eq!(root["target"].string().unwrap(), "stock-arm64-qemu");
    assert_eq!(root["kasumi_runtime"].string().unwrap(), "unmeasured");
    let expected_status = if reason.is_none() { "passed" } else { "failed" };
    assert_eq!(root["status"].string().unwrap(), expected_status);
    match reason {
        Some(reason) => assert_eq!(root["reason"].string().unwrap(), reason),
        None => assert!(matches!(root["reason"], Value::Null)),
    }
    match elapsed {
        Some(time) => assert_eq!(root["qemu_wall_ms"].integer().unwrap(), time),
        None => assert!(matches!(root["qemu_wall_ms"], Value::Null)),
    }
    assert_eq!(
        result.stderr,
        reason.map_or_else(Vec::new, |r| format!("{r}\n").into_bytes())
    );
    assert!(!String::from_utf8_lossy(&result.stdout).contains("PRIVATE"));
    report
}

fn checks(report: &Value, expected: [&str; 5]) {
    let c = report.object().unwrap()["checks"].object().unwrap();
    let names = [
        "guest_init",
        "fixture_read",
        "guest_end",
        "clean_shutdown",
        "kernel_fault_scan",
    ];
    assert_eq!(c.len(), names.len());
    for (name, wanted) in names.into_iter().zip(expected) {
        assert_eq!(c[name].string().unwrap(), wanted, "{name}");
    }
}

#[test]
fn witness_requires_exact_markers_and_order() {
    let log = Log::new();
    for data in [
        CLEAN.to_owned(),
        CLEAN.replace('\n', "\r\n\u{2028}"),
        format!("\u{a0}{}\u{a0}", CLEAN.replace('\n', "\u{a0}\n\u{a0}")),
    ] {
        checks(&log.check(data.as_bytes(), None), ["passed"; 5]);
    }
    for (data, values) in [
        (String::new(), ["unmeasured"; 5]),
        (
            format!("{CLEAN}\nKSN-SMOKE PASS fixture-read"),
            ["passed", "failed", "passed", "unmeasured", "unmeasured"],
        ),
        (
            CLEAN.lines().rev().collect::<Vec<_>>().join("\n"),
            ["passed", "passed", "passed", "unmeasured", "unmeasured"],
        ),
        (
            CLEAN.replace("PASS", "FAIL"),
            ["passed", "failed", "passed", "unmeasured", "unmeasured"],
        ),
        (
            format!("{CLEAN}\nKSN-SMOKE FAIL poweroff"),
            ["passed", "passed", "passed", "failed", "unmeasured"],
        ),
        (
            format!("{CLEAN}\nKSN-SMOKE OTHER"),
            ["passed", "passed", "passed", "unmeasured", "unmeasured"],
        ),
        (
            CLEAN.replace("PASS", "pass"),
            ["passed", "unmeasured", "passed", "unmeasured", "unmeasured"],
        ),
    ] {
        checks(&log.check(data.as_bytes(), Some(MARKER_ERROR)), values);
    }
}

#[test]
fn detects_only_expected_faults_and_keeps_failure_priority() {
    let log = Log::new();
    let cases: &[(&[u8], bool)] = &[
        (b"Kernel panic", true),
        (b"OoPS:", true),
        (b"xOops:", false),
        (b"_Oops:", false),
        (b"BUG:", true),
        (b"KASAN:", true),
        (b"UBSAN:", true),
        (b"CFI failure", true),
        ("Kernel panıc".as_bytes(), true),
        (b"\xff PRIVATE text", false),
    ];
    for &(line, fault) in cases {
        let data = [CLEAN.as_bytes(), b"\n", line].concat();
        let result = log.check(&data, fault.then_some(KERNEL_FAULT));
        checks(
            &result,
            if fault {
                ["passed", "passed", "passed", "unmeasured", "failed"]
            } else {
                ["passed"; 5]
            },
        );
    }
    fs::write(&log.path, format!("{CLEAN}\nKernel panic")).unwrap();
    for (code, timeout, reason) in [
        ("-9", false, "QEMU exited with status -9"),
        ("-9", true, "QEMU timed out"),
        ("0", true, "QEMU timed out"),
    ] {
        checks(
            &report(log.run(code, timeout), Some(reason), Some(420)),
            ["passed", "passed", "passed", "failed", "failed"],
        );
    }
    checks(
        &report(
            Log::command().arg("--setup-failed").output().unwrap(),
            Some("guest setup failed"),
            None,
        ),
        ["unmeasured"; 5],
    );
}

#[test]
fn rejects_oversize_and_nonregular_inputs_without_disclosing_paths() {
    let log = Log::new();
    fs::File::create(&log.path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    checks(
        &report(
            log.run("0", false),
            Some("serial log exceeds 16 MiB"),
            Some(420),
        ),
        ["unmeasured"; 5],
    );
    fs::remove_file(&log.path).unwrap();
    // A directory tests the regular-file gate without risk of a blocked process.
    fs::create_dir(&log.path).unwrap();
    let result = log.run("0", false);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"Cannot read stock serial log.\n");
}
