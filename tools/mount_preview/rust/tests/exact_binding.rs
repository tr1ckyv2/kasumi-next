// SPDX-License-Identifier: Apache-2.0
use kasumi_mount_preview::{fingerprint, parse, raw_digest};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const A: &str = r#"{"schema":1,"operations":[{"module":"qa-a","target":"/synthetic/私 🐈"},{"module":"qa-b","target":"/synthetic/a"}]}"#;
const B: &str = r#"{
    "operations": [
        { "target": "/synthetic/a", "module": "qa-b" },
        { "target": "/synthetic/\u79c1 \ud83d\udc08", "module": "qa-a" }
    ],
    "schema": 1
}"#;
const C: &str = r#"{"schema":1,"operations":[{"module":"qa-c","target":"/synthetic/私 🐈"},{"module":"qa-b","target":"/synthetic/a"}]}"#;
const BOOT: &str = "fixture-boot";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("kasumi-binding-{}-{nonce}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }

    fn report(&self, plan: &str, evidence_for: &str, evidence_boot: &str) -> Output {
        let plan_path = self.0.join("PRIVATE_PLAN.json");
        let evidence_path = self.0.join("PRIVATE_EVIDENCE.json");
        fs::write(&plan_path, plan).unwrap();
        fs::write(
            &evidence_path,
            format!(r#"{{"schema":1,"boot_id":"{evidence_boot}","plan_sha256":"{}","observations":[{{"module":"qa-a","target":"/synthetic/私 🐈","state":"applied","reason":"verified"}}]}}"#, raw_digest(evidence_for.as_bytes())),
        )
        .unwrap();
        Command::new(env!("CARGO_BIN_EXE_kasumi-boot-result"))
            .env("PATH", "")
            .arg(plan_path)
            .arg(evidence_path)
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

#[test]
fn formatting_order_and_unicode_escapes_do_not_change_the_semantic_digest() {
    let semantic = |plan: &str| fingerprint(&parse(plan.as_bytes()).unwrap());
    assert_ne!(raw_digest(A.as_bytes()), raw_digest(B.as_bytes()));
    assert_eq!(semantic(A), semantic(B));
    assert_ne!(semantic(A), semantic(C));
}

#[test]
fn equal_semantics_do_not_authorize_reusing_previous_observations() {
    let fixture = Fixture::new();
    let semantic = fingerprint(&parse(A.as_bytes()).unwrap());
    for plan in [A, B] {
        let raw = raw_digest(plan.as_bytes());
        let accepted = fixture.report(plan, plan, BOOT);
        assert_eq!(accepted.status.code(), Some(1)); // The other row is still unknown.
        assert!(accepted.stderr.is_empty());
        let report = String::from_utf8(accepted.stdout).unwrap();
        for field in [
            format!(r#""plan_sha256":"{raw}""#),
            format!(r#""plan_semantic_sha256":"{semantic}""#),
            r#""totals":{"applied":1,"skipped":0,"failed":0,"unknown":1}"#.into(),
        ] {
            assert!(report.contains(&field), "{field} absent from {report}");
        }
    }

    for (plan, evidence, boot) in [(B, A, BOOT), (A, B, BOOT), (A, A, "different-boot")] {
        let rejected = fixture.report(plan, evidence, boot);
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
        let message = String::from_utf8(rejected.stderr).unwrap();
        assert!(!message.contains("PRIVATE"));
        assert!(!message.contains("/synthetic"));
    }
}
