// SPDX-License-Identifier: Apache-2.0
use kasumi_kmi_device_label::catalog;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_kasumi-kmi-audit");
const CHECKED_IN: &str = include_str!("../../kmi_targets.json");
const TWO: &[&str] = &["android14-6.1", "android16-6.12"];

fn encode(targets: &[&str]) -> String {
    let rows: Vec<_> = targets.iter().map(|label| format!("\"{label}\"")).collect();
    format!(r#"{{"schema":1,"targets":[{}]}}"#, rows.join(","))
}

struct Sources(PathBuf);

impl Sources {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("kasumi-catalog-{}-{nonce}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn write(&self, path: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn catalog(&self, raw: impl AsRef<[u8]>) {
        self.write("tools/kmi_preflight/kmi_targets.json", raw);
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .env("PATH", "")
            .arg("--root")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Sources {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn shared_catalog_target_rules_cover_sort_order_and_capacity() {
    assert_eq!(catalog(CHECKED_IN).unwrap().len(), 8);
    assert_eq!(catalog(&encode(TWO)).unwrap(), TWO);
    let labels: Vec<_> = (10..75).map(|n| format!("android{n:02}-6.1")).collect();
    let labels: Vec<_> = labels.iter().map(String::as_str).collect();
    assert_eq!(catalog(&encode(&labels[..64])).unwrap().len(), 64);
    assert!(catalog(&encode(&labels)).is_none());

    let mut padded = encode(TWO);
    padded.push_str(&" ".repeat(8192 - padded.len()));
    assert_eq!(catalog(&padded).unwrap(), TWO);
    padded.push(' ');
    assert!(catalog(&padded).is_none());

    for invalid in [
        encode(&[]),
        encode(&[TWO[1], TWO[0]]),
        encode(&[TWO[0], TWO[0]]),
        encode(&["android1-6.1"]),
        r#"{"schema":true,"targets":["android14-6.1"]}"#.into(),
        r#"{"schema":1,"targets":["android14-6.1",]}"#.into(),
        r#"{"schema":1,"targets":["android14-6.1"]"#.into(),
    ] {
        assert!(
            catalog(&invalid).is_none(),
            "unexpectedly accepted {invalid}"
        );
    }
}

#[test]
fn static_audit_preserves_pass_drift_and_invalid_exit_statuses() {
    let src = Sources::new();
    src.catalog(encode(TWO));
    // These are inert text fixtures. No real workflows are invoked or edited.
    src.write(
        ".github/workflows/build-lkm.yml",
        concat!(
            "jobs:\n  build-lkm:\n    strategy:\n      matrix:\n        kmi:\n",
            "          - android16-6.12\n          - 'android14-6.1' # temporary\n",
        ),
    );
    let heading = "## KMI labels checked by the package tool\n\n";
    src.write(
        "docs/compatibility-evidence.md",
        format!("{heading}- `android16-6.12`\n- `android14-6.1`\n\n## Unrelated\n- ignored\n"),
    );
    let pass = src.run(&[]);
    assert_eq!(pass.status.code(), Some(0));
    let json = String::from_utf8(pass.stdout).unwrap();
    assert!(json.contains(r#""status": "in_sync""#));
    assert!(json.contains(r#""common_targets": ["android14-6.1", "android16-6.12"]"#));

    let emit = src.run(&["--emit", "guide"]);
    assert_eq!(emit.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(emit.stdout).unwrap(),
        format!("{heading}- `android14-6.1`\n- `android16-6.12`\n")
    );

    src.write(
        "docs/compatibility-evidence.md",
        format!("{heading}- `android14-6.1`\n"),
    );
    let drift = src.run(&[]);
    assert_eq!(drift.status.code(), Some(1));
    let json = String::from_utf8(drift.stdout).unwrap();
    assert!(json.contains(r#""status": "drift""#));
    assert!(
        json.contains(r#""guide": {"count": 1, "missing": ["android16-6.12"], "only_here": []}"#)
    );

    for invalid in [
        encode(&[TWO[1], TWO[0]]).into_bytes(),
        encode(&[TWO[0], TWO[0]]).into_bytes(),
        encode(&[]).into_bytes(),
        b"{\"schema\":1,\"targets\":[\"\xff\"]}".to_vec(),
        vec![b' '; 8193],
    ] {
        src.catalog(invalid);
        let rejected = src.run(&[]);
        assert_eq!(rejected.status.code(), Some(2));
        let json = String::from_utf8(rejected.stdout).unwrap();
        assert!(json.contains(r#""status": "invalid_source""#));
        assert!(!json.contains("common_targets") && !json.contains("kasumi-catalog-"));
    }
}
