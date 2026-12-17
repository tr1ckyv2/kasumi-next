// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use kasumi_support_report::json::{parse, Value};
use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::SystemTime,
};

const LABEL: &str = "host \"\\ 🐈\nARM";
const CHECKS: &str = r#"{"guest_init":"passed","fixture_read":"passed","guest_end":"passed","clean_shutdown":"passed","kernel_fault_scan":"passed"}"#;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let dir =
            std::env::temp_dir().join(format!("kasumi-timing-{}-{stamp}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn row(&self, n: usize, input: &str) -> PathBuf {
        let path = self.0.join(format!("PRIVATE-{n}.json"));
        fs::write(&path, input).unwrap();
        path
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stock(duration: &str) -> String {
    format!(
        r#"{{"schema":1,"target":"stock-arm64-qemu","kasumi_runtime":"unmeasured","status":"passed","qemu_wall_ms":{duration},"checks":{CHECKS}}}"#
    )
}

fn run(paths: &[PathBuf], save: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kasumi-qemu-timing"));
    cmd.args(["--label", LABEL]);
    if let Some(path) = save {
        cmd.arg("--output").arg(path);
    }
    cmd.args(paths).output().unwrap()
}

fn verify(bytes: &[u8], passed: i64, failed: i64, p50: &str, p95: Option<i64>) {
    let summary = parse(bytes).unwrap();
    let obj = summary.object().unwrap();
    for (key, value) in [
        ("label", LABEL),
        ("target", "stock-arm64-qemu"),
        ("metric", "qemu_host_wall_ms"),
        ("kasumi_runtime", "unmeasured"),
    ] {
        assert_eq!(obj[key].string().unwrap(), value);
    }
    for (key, value) in [
        ("schema", 1),
        ("samples_passed", passed),
        ("samples_failed", failed),
        ("p95_min_samples", 20),
    ] {
        assert_eq!(obj[key].integer().unwrap(), value);
    }
    assert_eq!(obj.len(), 10);
    match p95 {
        Some(ms) => assert_eq!(obj["p95_ms"].integer().unwrap(), ms),
        None => assert!(matches!(obj["p95_ms"], Value::Null)),
    }
    // The crate's JSON parser does not expose fractions as numeric values.
    let expected = format!("\"p50_ms\": {p50},");
    assert!(std::str::from_utf8(bytes)
        .unwrap()
        .lines()
        .any(|line| line.trim() == expected));
}

#[test]
fn percentiles_match_explicit_boundary_examples() {
    let f = Scratch::new();
    for (n, median, p95) in [
        (1, "0", None),
        (2, "0.5", None),
        (19, "9", None),
        (20, "9.5", Some(18)),
        (21, "10", Some(19)),
        (40, "19.5", Some(37)),
    ] {
        let paths: Vec<_> = (0..n)
            .map(|i| f.row(i, &stock(&(n - 1 - i).to_string())))
            .collect();
        let result = run(&paths, None);
        assert!(result.status.success(), "{result:?}");
        verify(&result.stdout, n as i64, 0, median, p95);
    }
    let sample = stock("9223372036854775807");
    let result = run(&[f.row(0, &sample), f.row(1, &sample)], None);
    assert!(result.status.success());
    verify(&result.stdout, 2, 0, "9223372036854775807.0", None);
}

#[test]
fn failed_samples_keep_report_but_not_success_status() {
    let f = Scratch::new();
    let failed = stock("10").replace("\"status\":\"passed\"", "\"status\":\"failed\"");
    let bad = f.row(0, &failed);
    let good = f.row(1, &stock("1"));
    let dest = f.0.join("out.json");
    let result = run(&[bad.clone(), good], Some(&dest));
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    verify(&fs::read(dest).unwrap(), 1, 1, "1", None);
    let all_failed = run(&[bad], None);
    assert_eq!(all_failed.status.code(), Some(1));
    verify(&all_failed.stdout, 0, 1, "null", None);
}

#[test]
fn invalid_input_does_not_publish_or_leak_paths() {
    let f = Scratch::new();
    let dest = f.0.join("out.json");
    fs::write(&dest, b"unchanged").unwrap();
    for bad in [
        stock("-1"),
        stock("true"),
        stock("1.2"),
        stock("1").replace(CHECKS, "{}"),
        stock("1").replace("stock-arm64-qemu", "other"),
        stock("1").replace("\"unmeasured\"", "\"measured\""),
        r#"{"schema":1,"schema":1}"#.to_owned(),
        "x".repeat(64 * 1024 + 1),
    ] {
        let path = f.row(0, &bad);
        let result = run(&[f.row(1, &stock("5")), path], Some(&dest));
        assert_eq!(result.status.code(), Some(2), "{bad:?}");
        assert_eq!(fs::read(&dest).unwrap(), b"unchanged");
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("PRIVATE"));
    }
}

#[test]
fn canonical_aliases_and_cycles_cannot_replace_input() {
    let f = Scratch::new();
    let original = stock("10");
    let data = f.row(0, &original);
    let alias = f.0.join("alias");
    symlink(&data, &alias).unwrap();
    assert_eq!(
        run(&[data.clone(), alias.clone()], None).status.code(),
        Some(2)
    );
    assert_eq!(
        run(std::slice::from_ref(&data), Some(&alias)).status.code(),
        Some(2)
    );
    let cycle = f.0.join("cycle");
    symlink("cycle", &cycle).unwrap();
    assert_eq!(run(&[cycle], None).status.code(), Some(2));
    assert_eq!(fs::read_to_string(data).unwrap(), original);
}
