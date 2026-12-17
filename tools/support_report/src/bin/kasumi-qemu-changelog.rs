// SPDX-License-Identifier: Apache-2.0
//! Render the existing stock-QEMU changelog from local Git and saved run data.
#![forbid(unsafe_code)]
use kasumi_support_report::json::{self, Object, Value};
use std::{
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
};

type Result<T> = std::result::Result<T, &'static str>;
const USAGE: &str = "Usage: kasumi-qemu-changelog --runs FILE --branch BRANCH --run-number NUMBER [--default-ref REF] [--prior-branch BRANCH] [--output FILE] [--github-output FILE]";

struct Args {
    runs: PathBuf,
    branch: String,
    number: i64,
    default_ref: String,
    prior_branch: Option<String>,
    output: PathBuf,
    github_output: Option<PathBuf>,
}

fn options(mut args: impl Iterator<Item = OsString>) -> Result<Option<Args>> {
    let (
        mut runs,
        mut branch,
        mut number,
        mut default_ref,
        mut prior_branch,
        mut output,
        mut github_output,
    ) = (None, None, None, None, None, None, None);
    let text = |arg: OsString| arg.into_string().map_err(|_| USAGE);
    while let Some(arg) = args.next() {
        let arg = arg.to_str().ok_or(USAGE)?;
        if matches!(arg, "--help" | "-h") {
            return Ok(None);
        }
        let (option, embedded) = arg
            .split_once('=')
            .map_or((arg, None), |(key, value)| (key, Some(value)));
        let value = embedded
            .map(OsString::from)
            .or_else(|| args.next())
            .ok_or(USAGE)?;
        match option {
            "--runs" => runs = Some(PathBuf::from(value)),
            "--branch" => branch = Some(text(value)?),
            "--run-number" => number = Some(text(value)?.parse().map_err(|_| USAGE)?),
            "--default-ref" => default_ref = Some(text(value)?),
            "--prior-branch" => prior_branch = Some(text(value)?),
            "--output" => output = Some(PathBuf::from(value)),
            "--github-output" => github_output = Some(PathBuf::from(value)),
            _ => return Err(USAGE),
        }
    }
    Ok(Some(Args {
        runs: runs.ok_or(USAGE)?,
        branch: branch.ok_or(USAGE)?,
        number: number.ok_or(USAGE)?,
        default_ref: default_ref.unwrap_or_else(|| "origin/main".to_owned()),
        prior_branch,
        output: output.unwrap_or_else(|| "qemu-changelog.txt".into()),
        github_output,
    }))
}

fn field<'a>(row: &'a Object, key: &str) -> Option<&'a str> {
    row.get(key)?.string().ok()
}

fn sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn baseline<'a>(
    runs: &'a [Value],
    branch: &str,
    previous: Option<&str>,
    number: i64,
    mut is_ancestor: impl FnMut(&str) -> Result<bool>,
) -> Result<Option<(&'a str, i64)>> {
    let mut candidates = Vec::new();
    for value in runs {
        let row = value.object().map_err(|_| "invalid workflow run")?;
        let Some(head_branch) = field(row, "head_branch") else {
            continue;
        };
        if (head_branch != branch && Some(head_branch) != previous)
            || field(row, "conclusion") != Some("success")
            || !matches!(field(row, "event"), Some("push" | "workflow_dispatch"))
        {
            continue;
        }
        let Some(run) = row
            .get("run_number")
            .and_then(|v| v.integer().ok())
            .filter(|&run| run < number)
        else {
            continue;
        };
        let Some(commit) = field(row, "head_sha").filter(|commit| sha(commit)) else {
            continue;
        };
        candidates.push((commit, run));
    }
    // Stable order preserves source ordering for equal numbers.
    candidates.sort_by_key(|&(_, run)| std::cmp::Reverse(run));
    for (commit, run) in candidates {
        if is_ancestor(commit)? {
            return Ok(Some((commit, run)));
        }
    }
    Ok(None)
}

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .args(args)
        .output()
        .map_err(|_| "cannot start Git")?;
    if !output.status.success() {
        return Err("Git could not resolve the changelog range");
    }
    let text = String::from_utf8_lossy(&output.stdout)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    Ok(text.trim().to_owned())
}

fn ancestor(candidate: &str, head: &str) -> Result<bool> {
    Command::new("git")
        .args(["merge-base", "--is-ancestor", candidate, head])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .map_err(|_| "cannot start Git")
}

fn report(branch: &str, number: i64, head: &str, base: &str, note: &str, entries: &str) -> String {
    let entries = if entries.is_empty() {
        "No new commits."
    } else {
        entries
    };
    format!("ARM64 QEMU test build #{number}\nBranch: {branch}\nBase: {base} ({note})\nHead: {head}\n\n{entries}\n")
}

fn run(args: Args) -> Result<()> {
    let head = git(&["rev-parse", "HEAD"])?;
    let raw = fs::read(&args.runs).map_err(|_| "cannot read run history")?;
    let history = json::parse(&raw).map_err(|_| "invalid workflow history JSON")?;
    let records = history
        .object()
        .ok()
        .and_then(|obj| obj.get("workflow_runs"))
        .and_then(|runs| runs.array().ok())
        .ok_or("missing workflow runs")?;
    let (base, note) = match baseline(
        records,
        &args.branch,
        args.prior_branch.as_deref(),
        args.number,
        |commit| ancestor(commit, &head),
    )? {
        Some((base, run)) => (base.to_owned(), format!("successful run #{run}")),
        None => (
            git(&["merge-base", "--", &args.default_ref, &head])?,
            format!(
                "merge base with {}; no prior successful ancestor in run history",
                args.default_ref
            ),
        ),
    };
    let range = format!("{base}..{head}");
    let entries = git(&[
        "log",
        "--reverse",
        "--topo-order",
        "--format=%h  %s",
        &range,
        "--",
    ])?;
    fs::write(
        &args.output,
        report(&args.branch, args.number, &head, &base, &note, &entries),
    )
    .map_err(|_| "cannot write changelog")?;
    if let Some(path) = args.github_output {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| "cannot open GitHub output")?;
        writeln!(file, "has_commits={}", !entries.is_empty())
            .map_err(|_| "cannot write GitHub output")?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match options(env::args_os().skip(1)) {
        Ok(Some(args)) => match run(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("Cannot render QEMU changelog: {err}");
                ExitCode::from(1)
            }
        },
        Ok(None) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(usage) => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(run: &str, sha: char, branch: &str, conclusion: &str, event: &str) -> Value {
        let commit = sha.to_string().repeat(40);
        let raw = format!(
            r#"{{"run_number":{run},"head_sha":"{commit}","head_branch":"{branch}","conclusion":"{conclusion}","event":"{event}"}}"#
        );
        json::parse(raw.as_bytes()).unwrap()
    }
    #[test]
    fn latest_successful_ancestor_only_with_stable_ties() {
        let runs = [
            record("8", 'a', "test", "success", "push"),
            record("8", 'd', "test", "success", "workflow_dispatch"),
            record("9", 'b', "test", "success", "push"),
            record("10", 'a', "test", "failure", "push"),
            record("11", 'a', "main", "success", "push"),
            record("12", 'a', "test", "success", "pull_request"),
            record("13", 'a', "test", "success", "push"),
            record("true", 'a', "test", "success", "push"),
            record("12", 'A', "test", "success", "push"),
        ];
        let mut attempted = Vec::new();
        let chosen = baseline(&runs, "test", None, 13, |commit| {
            attempted.push(commit.as_bytes()[0]);
            Ok(commit.starts_with('a') || commit.starts_with('d'))
        })
        .unwrap();
        assert_eq!(attempted, b"ba");
        assert_eq!(chosen.unwrap().1, 8);
    }
    #[test]
    fn previous_branch_requires_explicit_opt_in() {
        let runs = [record("1", 'a', "former", "success", "push")];
        assert_eq!(
            baseline(&runs, "main", None, 2, |_| Ok(true)).unwrap(),
            None
        );
        assert_eq!(
            baseline(&runs, "main", Some("former"), 2, |_| Ok(true))
                .unwrap()
                .unwrap()
                .1,
            1
        );
        assert_eq!(
            baseline(&runs, "main", Some("former"), 2, |_| Ok(false)).unwrap(),
            None
        );
    }
    #[test]
    fn report_preserves_exact_text_and_empty_range() {
        assert_eq!(report("test", 42, "HEAD", "BASE", "successful run #41", "a123  Türkçe 🐈"),
            "ARM64 QEMU test build #42\nBranch: test\nBase: BASE (successful run #41)\nHead: HEAD\n\na123  Türkçe 🐈\n");
        assert!(
            report("test", 1, "HEAD", "BASE", "fallback", "").ends_with("\n\nNo new commits.\n")
        );
    }
}
