// SPDX-License-Identifier: Apache-2.0
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const BIN: &str = env!("CARGO_BIN_EXE_kasumi-kmi-audit");
const WORKFLOW: &str = ".github/workflows/build-lkm.yml";
const GUIDE: &str = "docs/compatibility-evidence.md";
const CATALOG: &str = "tools/kmi_preflight/kmi_targets.json";
const WORKFLOW_TEXT: &str = r#"jobs:
  build-lkm:
    strategy:
      matrix:
        kmi:
          - android12-5.10
          - "android13-5.15" # comment
"#;
const GUIDE_TEXT: &str = "## KMI labels checked by the package tool\n\n- `android12-5.10`\n- `android15-6.6`\n\n## Example\n- `android17-6.18`\n";
const CAT_TEXT: &str = r#"{"schema":1,"targets":["android12-5.10","android14-6.1"]}"#;

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let temp = std::env::temp_dir();
        let root = (0..)
            .find_map(|i| {
                let root = temp.join(format!("kasumi-matrix-{name}-{}-{i}", std::process::id()));
                match fs::create_dir(&root) {
                    Ok(()) => Some(root),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => None,
                    Err(e) => panic!("cannot create fixture: {e}"),
                }
            })
            .unwrap();
        let fixture = Self(root);
        for (file, text) in [
            (WORKFLOW, WORKFLOW_TEXT),
            (GUIDE, GUIDE_TEXT),
            (CATALOG, CAT_TEXT),
        ] {
            let path = fixture.0.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(root: &Path, args: &[&str], code: i32) -> Output {
    let result = Command::new(BIN)
        .env("PATH", "")
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    result
}

#[test]
fn aligned_checkout_and_exact_drift_report() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let result = run(&root, &[], 0);
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains(r#""status": "in_sync""#));

    let fixture = Fixture::new("drift");
    let result = run(&fixture.0, &[], 1);
    let expected = concat!(
        r#"{"schema": 1, "status": "drift", "common_targets": ["android12-5.10"], "sources": {"#,
        r#""build_matrix": {"count": 2, "missing": ["android14-6.1", "android15-6.6"], "only_here": ["android13-5.15"]}, "#,
        r#""package_preflight": {"count": 2, "missing": ["android13-5.15", "android15-6.6"], "only_here": ["android14-6.1"]}, "#,
        r#""guide": {"count": 2, "missing": ["android13-5.15", "android14-6.1"], "only_here": ["android15-6.6"]}}}"#,
        "\n"
    );
    assert_eq!(result.stdout, expected.as_bytes());
}

#[test]
fn malformed_sources_are_not_reported_as_drift() {
    let fixture = Fixture::new("invalid");
    let oversized = "x".repeat(1024 * 1024 + 1);
    let cases = [
        (
            WORKFLOW,
            WORKFLOW_TEXT.replace("android13-5.15", "android12-5.10"),
            WORKFLOW_TEXT,
            "workflow: malformed, empty or duplicate KMI entry",
        ),
        (
            WORKFLOW,
            WORKFLOW_TEXT.replace("kmi:", "kmi: [android12-5.10]"),
            WORKFLOW_TEXT,
            "workflow: missing static block",
        ),
        (
            WORKFLOW,
            oversized,
            WORKFLOW_TEXT,
            "input exceeds byte budget",
        ),
        (
            GUIDE,
            GUIDE_TEXT.replace("android15-6.6", "invalid"),
            GUIDE_TEXT,
            "guide: malformed, empty or duplicate KMI entry",
        ),
        (
            GUIDE,
            GUIDE_TEXT.repeat(2),
            GUIDE_TEXT,
            "guide: duplicate KMI labels heading",
        ),
        (
            CATALOG,
            CAT_TEXT.replace("android14-6.1", "android12-5.10"),
            CAT_TEXT,
            "invalid KMI catalog",
        ),
    ];
    for (file, bad, good, reason) in cases {
        let path = fixture.0.join(file);
        fs::write(&path, bad).unwrap();
        let result = run(&fixture.0, &[], 2);
        assert_eq!(
            result.stdout,
            format!("{{\"schema\": 1, \"status\": \"invalid_source\", \"error\": \"{reason}\"}}\n")
                .as_bytes()
        );
        fs::write(path, good).unwrap();
    }
}

#[test]
fn emit_is_exact_and_does_not_write_sources() {
    let fixture = Fixture::new("emit");
    let cases = [
        (
            "guide",
            "## KMI labels checked by the package tool\n\n- `android12-5.10`\n- `android14-6.1`\n",
        ),
        (
            "workflow",
            "        kmi:\n          - android12-5.10\n          - android14-6.1\n",
        ),
    ];
    for (kind, expected) in cases {
        assert_eq!(
            run(&fixture.0, &["--emit", kind], 0).stdout,
            expected.as_bytes()
        );
    }
    for (file, expected) in [
        (WORKFLOW, WORKFLOW_TEXT),
        (GUIDE, GUIDE_TEXT),
        (CATALOG, CAT_TEXT),
    ] {
        assert_eq!(fs::read(fixture.0.join(file)).unwrap(), expected.as_bytes());
    }
}
