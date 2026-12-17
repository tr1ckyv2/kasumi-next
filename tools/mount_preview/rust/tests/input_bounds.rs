// SPDX-License-Identifier: Apache-2.0
use kasumi_mount_preview::{quote, raw_digest, BYTES, OPS};
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const EMPTY: &[u8] = br#"{"schema":1,"operations":[]}"#;
const BOOT: &str = "fixture-boundary";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let index = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "kasumi-bounds-{}-{nonce}-{index}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }

    fn observations(plan: &[u8]) -> Vec<u8> {
        format!(
            r#"{{"schema":1,"boot_id":"{BOOT}","plan_sha256":"{}","observations":[]}}"#,
            raw_digest(plan)
        )
        .into_bytes()
    }

    fn boot(&self, plan: &[u8], evidence: &[u8]) -> Output {
        let plan_file = self.0.join("PRIVATE_PLAN.json");
        let evidence_file = self.0.join("PRIVATE_EVIDENCE.json");
        fs::write(&plan_file, plan).unwrap();
        fs::write(&evidence_file, evidence).unwrap();
        Command::new(env!("CARGO_BIN_EXE_kasumi-boot-result"))
            .env("PATH", "")
            .arg(plan_file)
            .arg(evidence_file)
            .args(["--boot-id", BOOT])
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn preview(plan: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kasumi-mount-preview"))
        .env("PATH", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(plan).unwrap();
    child.wait_with_output().unwrap()
}

fn plan(path: &str) -> Vec<u8> {
    format!(
        r#"{{"schema":1,"operations":[{{"module":"qa","target":{}}}]}}"#,
        quote(path)
    )
    .into_bytes()
}

fn invalid_plan(fixture: &Fixture, input: &[u8], expected: &str) {
    let result = preview(input);
    assert_eq!(result.status.code(), Some(2), "{expected}");
    let report = String::from_utf8(result.stdout).unwrap();
    assert!(report.contains(r#""status":"invalid_plan""#));
    assert!(report.contains(expected), "{report}");
    assert!(!report.contains("PRIVATE"));
    let result = fixture.boot(input, &Fixture::observations(input));
    assert_eq!(result.status.code(), Some(2), "{expected}");
    assert!(result.stdout.is_empty());
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(error.contains(expected), "{error}");
    assert!(!error.contains("PRIVATE"));
}

#[test]
fn both_clis_reject_invalid_unicode_duplicate_keys_and_deep_json() {
    let fixture = Fixture::new();
    let deep = format!(
        r#"{{"schema":1,"operations":{}0{}}}"#,
        "[".repeat(70),
        "]".repeat(70)
    );
    for raw in [
        &b"{\"PRIVATE\":\"\xff\"}"[..],
        br#"{"schema":1,"operations":[{"module":"qa","target":"/PRIVATE/\ud83d"}]}"#,
        br#"{"schema":1,"operations":[],"\u006fperations":[]}"#,
        br#"{"schema":1,"operations":[{"module":"qa","target":"/PRIVATE","target":"/other"}]}"#,
        deep.as_bytes(),
    ] {
        invalid_plan(&fixture, raw, "invalid UTF-8 JSON plan");
    }
    for forbidden in ['\u{200f}', '\u{e000}'] {
        invalid_plan(
            &fixture,
            &plan(&format!("/PRIVATE/{forbidden}")),
            "invalid absolute file target",
        );
    }
}

#[test]
fn exact_byte_depth_and_operation_budgets_are_not_off_by_one() {
    let fixture = Fixture::new();
    let mut input = EMPTY.to_vec();
    input.resize(BYTES, b' ');
    assert_eq!(preview(&input).status.code(), Some(0));
    assert_eq!(
        fixture
            .boot(&input, &Fixture::observations(&input))
            .status
            .code(),
        Some(0)
    );
    input.push(b' ');
    invalid_plan(&fixture, &input, "plan exceeds 1 MiB");

    for target in [
        format!("/{}", "é".repeat(2047)),
        format!("/{}b", "a/".repeat(127)),
    ] {
        assert_eq!(preview(&plan(&target)).status.code(), Some(0));
    }
    for target in [
        format!("/{}b", "é".repeat(2047)),
        format!("/{}b", "a/".repeat(128)),
    ] {
        invalid_plan(&fixture, &plan(&target), "invalid absolute file target");
    }

    let entries = (0..OPS)
        .map(|n| format!(r#"{{"module":"qa","target":"/synthetic/p{n}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let maximum = format!(r#"{{"schema":1,"operations":[{entries}]}}"#);
    let overflow =
        format!(r#"{{"schema":1,"operations":[{entries},{{"module":"qa","target":"/extra"}}]}}"#);
    assert_eq!(preview(maximum.as_bytes()).status.code(), Some(0));
    invalid_plan(&fixture, overflow.as_bytes(), "too many operations");
}

#[test]
fn observations_require_their_own_byte_and_json_limits() {
    let fixture = Fixture::new();
    let mut at_limit = Fixture::observations(EMPTY);
    at_limit.resize(BYTES, b' ');
    assert_eq!(fixture.boot(EMPTY, &at_limit).status.code(), Some(0));
    at_limit.push(b' ');
    for (evidence, message) in [
        (&at_limit[..], "observations exceed 1 MiB"),
        (
            &b"{\"observations\":\"\xff\"}"[..],
            "invalid observations JSON",
        ),
        (
            br#"{"observations":[],"observations":[]}"#,
            "invalid observations JSON",
        ),
    ] {
        let rejected = fixture.boot(EMPTY, evidence);
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
        let error = String::from_utf8(rejected.stderr).unwrap();
        assert!(error.contains(message), "{error}");
        assert!(!error.contains("PRIVATE"));
    }
}
