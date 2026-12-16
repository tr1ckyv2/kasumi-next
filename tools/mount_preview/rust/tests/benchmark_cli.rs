use std::path::Path;
use std::process::Command;

const BENCH: &str = env!("CARGO_BIN_EXE_kasumi-plan-bench");

#[test]
fn both_offline_commands_match_reference_reports_without_python() {
    let dir = Path::new(env!("CARGO_BIN_EXE_kasumi-mount-preview"))
        .parent()
        .unwrap();
    let output = Command::new(BENCH)
        .env("PATH", "")
        .arg("--rust-bin-dir")
        .arg(dir)
        .args(["--trials", "2"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let report = String::from_utf8(output.stdout).unwrap();
    // Exact stdout digests recorded from the prior Rust binary at c01e78f.
    let expected = [
        "dc8e8e3185e6438a157933b852f9dd399a4611c58d6a3243bf5ce7dde2f5c584",
        "2dd9f76c26584271ce1f564e08db8bb99acc99d0c798e8888d60306cc82a9881",
        "a213f24cc766f50f56ef8e90fbb13041dc5a23389c27d06a9e9ee153c33d7480",
        "a2fd2c81f8f1e331ffebcb212fed9aca7f57489e59d8618d360a97ee2756c3d3",
        "8574f256b71dc33e2541b08bc75f6e7d7fca54a708547b66d4b6e45bda329cb9",
        "c1835e45fe40a6ffe878de929cf3e8973c5d408db3247652f27b10c05000dbf7",
    ];
    let actual: Vec<_> = report
        .split(r#""report_sha256":""#)
        .skip(1)
        .map(|tail| tail.split('"').next().unwrap())
        .collect();
    assert_eq!(&actual[..expected.len()], expected);
    assert_eq!(actual.len(), 24);
    for scenario in ["mixed", "deep", "unicode", "dense"] {
        assert_eq!(
            report
                .matches(&format!(r#""scenario":"{scenario}""#))
                .count(),
            6
        );
    }
    assert_eq!(report.matches("\"p95_ms\":").count(), 24);
    assert_eq!(report.matches("\"peak_rss_kib\":").count(), 24);
}

#[test]
fn invalid_trial_count_fails_without_results() {
    for trials in ["0", "26", "invalid"] {
        let output = Command::new(BENCH)
            .args(["--trials", trials])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--trials expects"));
    }
}
