// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::SystemTime,
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn run(dir: &Path, output: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kasumi-qemu-changelog"))
        .current_dir(dir)
        .args([
            "--runs",
            "runs.json",
            "--branch",
            "test",
            "--run-number",
            "42",
            "--default-ref",
            "baseline",
            "--output",
            output,
            "--github-output",
            "flag",
        ])
        .output()
        .unwrap()
}

#[test]
fn saved_run_and_fallback_match_the_existing_changelog_format() {
    let stamp = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos();
    let dir =
        std::env::temp_dir().join(format!("kasumi-git-report-{}-{stamp}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let fixture = Scratch(dir);
    let dir = &fixture.0;
    git(dir, &["init", "-q", "--template="]);
    git(dir, &["commit", "--allow-empty", "-m", "baseline"]);
    git(dir, &["tag", "baseline"]);
    let base = git(dir, &["rev-parse", "HEAD"]);
    git(dir, &["commit", "--allow-empty", "-m", "Türkçe test 🐈"]);
    git(dir, &["commit", "--allow-empty", "-m", "another entry"]);
    let head = git(dir, &["rev-parse", "HEAD"]);
    let entries = git(
        dir,
        &[
            "log",
            "--reverse",
            "--topo-order",
            "--format=%h  %s",
            &format!("{base}..{head}"),
            "--",
        ],
    );
    for (data, title, selected, wanted) in [
        (
            format!(
                r#"{{"workflow_runs":[{{"head_branch":"test","conclusion":"success","event":"push","run_number":41,"head_sha":"{base}"}}]}}"#
            ),
            "successful run #41",
            base.as_str(),
            entries.as_str(),
        ),
        (
            r#"{"workflow_runs":[]}"#.to_owned(),
            "merge base with baseline; no prior successful ancestor in run history",
            base.as_str(),
            entries.as_str(),
        ),
        (
            format!(
                r#"{{"workflow_runs":[{{"head_branch":"test","conclusion":"success","event":"push","run_number":41,"head_sha":"{head}"}}]}}"#
            ),
            "successful run #41",
            head.as_str(),
            "No new commits.",
        ),
    ] {
        fs::write(dir.join("runs.json"), data).unwrap();
        let output = run(dir, "result");
        assert!(output.status.success(), "{output:?}");
        let report = fs::read_to_string(dir.join("result")).unwrap();
        assert_eq!(report, format!("ARM64 QEMU test build #42\nBranch: test\nBase: {selected} ({title})\nHead: {head}\n\n{wanted}\n"));
    }
    assert_eq!(
        fs::read_to_string(dir.join("flag")).unwrap(),
        "has_commits=true\nhas_commits=true\nhas_commits=false\n"
    );
}
