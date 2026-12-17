// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use kasumi_kmi_device_label::catalog;
use std::{
    collections::BTreeSet,
    env,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
};

const WORKFLOW: &str = ".github/workflows/build-lkm.yml";
const GUIDE: &str = "docs/compatibility-evidence.md";
const CATALOG: &str = "tools/kmi_preflight/kmi_targets.json";
const HEADING: &str = "## KMI labels checked by the package tool";
const MAX_SOURCE: u64 = 1024 * 1024;
type Labels<'a> = BTreeSet<&'a str>;

fn read(root: &Path, path: &str, limit: u64) -> Result<String, &'static str> {
    let path = root.join(path);
    if !fs::metadata(&path)
        .map_err(|_| "unreadable input")?
        .is_file()
    {
        return Err("expected a regular input file");
    }
    let mut input = String::new();
    File::open(path)
        .map_err(|_| "unreadable input")?
        .take(limit + 1)
        .read_to_string(&mut input)
        .map_err(|_| "unreadable or invalid UTF-8 input")?;
    if input.len() as u64 > limit {
        return Err("input exceeds byte budget");
    }
    Ok(input)
}

fn labeled_entry(input: &str) -> Option<&str> {
    let input = input.strip_prefix('-')?.trim_start();
    if let Some(quote @ ('"' | '\'')) = input.chars().next() {
        let (label, tail) = input[1..].split_once(quote)?;
        let tail = tail.trim_start();
        return (tail.is_empty() || tail.starts_with('#')).then_some(label);
    }
    Some(
        input
            .split_once('#')
            .map_or(input, |(label, _)| label)
            .trim_end(),
    )
}

fn valid_label(label: &str) -> bool {
    let Some((android, kernel)) = label
        .strip_prefix("android")
        .and_then(|s| s.split_once('-'))
    else {
        return false;
    };
    let Some((major, minor)) = kernel.split_once('.') else {
        return false;
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    android.len() == 2
        && digits(android)
        && [major, minor]
            .iter()
            .all(|s| (1..=2).contains(&s.len()) && digits(s))
}

fn extract<'a>(
    entries: impl Iterator<Item = Option<&'a str>>,
    name: &'static str,
) -> Result<Labels<'a>, &'static str> {
    let mut found = BTreeSet::new();
    for entry in entries {
        if let Some(entry) = entry.filter(|value| valid_label(value)) {
            if !found.insert(entry) {
                return Err(name);
            }
        } else {
            return Err(name);
        }
    }
    if found.is_empty() {
        Err(name)
    } else {
        Ok(found)
    }
}

fn significant(line: &str) -> bool {
    let line = line.trim_start();
    !line.is_empty() && !line.starts_with('#')
}

fn children<'a>(raw: &'a str, expr: &str, indent: usize) -> Result<&'a str, &'static str> {
    let prefix = " ".repeat(indent) + expr + ":";
    let (mut start, mut end) = (None, None);
    let mut offset = 0;
    for physical in raw.split_inclusive('\n') {
        // Use the same CRLF and terminal-line rules as the original str::lines.
        let line = physical.lines().next().unwrap_or_default();
        if start.is_some()
            && end.is_none()
            && significant(line)
            && line.len() - line.trim_start_matches(' ').len() <= indent
        {
            end = Some(offset);
        }
        if matches!(line.strip_prefix(&prefix), Some(tail)
            if tail.trim().is_empty() || tail.trim_start().starts_with('#'))
        {
            // The old parser looked for duplicates across the whole parent.
            if start.is_some() {
                return Err("workflow: duplicate static block");
            }
            start = Some(offset + physical.len());
        }
        offset += physical.len();
    }
    let start = start.ok_or("workflow: missing static block")?;
    Ok(&raw[start..end.unwrap_or(raw.len())])
}

fn workflow(mut raw: &str) -> Result<Labels<'_>, &'static str> {
    for (depth, key) in ["jobs", "build-lkm", "strategy", "matrix", "kmi"]
        .iter()
        .enumerate()
    {
        raw = children(raw, key, depth * 2)?;
    }
    extract(
        raw.lines()
            .filter(|line| significant(line))
            .map(|line| line.strip_prefix("          ").and_then(labeled_entry)),
        "workflow: malformed, empty or duplicate KMI entry",
    )
}

fn heading(line: &str) -> bool {
    let n = line.bytes().take_while(|&b| b == b'#').count();
    (1..=2).contains(&n) && line[n..].chars().next().map_or(true, char::is_whitespace)
}

fn guide(raw: &str) -> Result<Labels<'_>, &'static str> {
    let mut markers = raw.lines().enumerate().filter(|(_, line)| *line == HEADING);
    let (index, _) = markers.next().ok_or("guide: missing KMI labels heading")?;
    if markers.next().is_some() {
        return Err("guide: duplicate KMI labels heading");
    }
    extract(
        raw.lines()
            .skip(index + 1)
            .take_while(|line| !heading(line))
            .filter(|line| line.starts_with('-'))
            .map(|line| {
                line.trim_end()
                    .strip_prefix("- `")
                    .and_then(|s| s.strip_suffix('`'))
            }),
        "guide: malformed, empty or duplicate KMI entry",
    )
}

fn json_list<'a>(labels: impl IntoIterator<Item = &'a &'a str>) -> String {
    let items = labels
        .into_iter()
        .map(|label| format!("\"{label}\""))
        .collect::<Vec<_>>();
    format!("[{}]", items.join(", "))
}

fn compare(sources: [Labels<'_>; 3]) -> (bool, String) {
    let union: Labels<'_> = sources.iter().flat_map(|set| set.iter().copied()).collect();
    let common: Labels<'_> = union
        .iter()
        .copied()
        .filter(|label| sources.iter().all(|s| s.contains(label)))
        .collect();
    let in_sync = union == common;
    let status = if in_sync { "in_sync" } else { "drift" };
    let common = json_list(&common);
    let mut parts = Vec::new();
    for (index, (name, set)) in ["build_matrix", "package_preflight", "guide"]
        .iter()
        .zip(&sources)
        .enumerate()
    {
        let missing = json_list(union.difference(set));
        let only = json_list(set.iter().filter(|label| {
            sources
                .iter()
                .enumerate()
                .all(|(i, s)| i == index || !s.contains(*label))
        }));
        parts.push(format!(
            "\"{name}\": {{\"count\": {}, \"missing\": {missing}, \"only_here\": {only}}}",
            set.len()
        ));
    }
    (in_sync, format!("{{\"schema\": 1, \"status\": \"{status}\", \"common_targets\": {common}, \"sources\": {{{}}}}}", parts.join(", ")))
}

fn run(root: &Path, emit: Option<&str>) -> Result<u8, &'static str> {
    let raw_catalog = read(root, CATALOG, 8192)?;
    let labels = catalog(&raw_catalog).ok_or("invalid KMI catalog")?;
    match emit {
        Some("workflow") => {
            println!("        kmi:");
            for label in labels {
                println!("          - {label}");
            }
            return Ok(0);
        }
        Some("guide") => {
            println!("{HEADING}\n");
            for label in labels {
                println!("- `{label}`");
            }
            return Ok(0);
        }
        Some(_) => return Err("invalid emit format"),
        None => {}
    }
    let raw_workflow = read(root, WORKFLOW, MAX_SOURCE)?;
    let raw_guide = read(root, GUIDE, MAX_SOURCE)?;
    let (in_sync, json) = compare([
        workflow(&raw_workflow)?,
        labels.into_iter().collect(),
        guide(&raw_guide)?,
    ]);
    println!("{json}");
    Ok(u8::from(!in_sync))
}

fn main() -> ExitCode {
    let mut root = None;
    let mut emit = None;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--root" && root.is_none() {
            root = match args.next() {
                Some(arg) => Some(PathBuf::from(arg)),
                None => return ExitCode::from(2),
            };
        } else if arg == "--emit" && emit.is_none() {
            emit = match args.next().and_then(|s| s.into_string().ok()) {
                Some(arg) => Some(arg),
                None => return ExitCode::from(2),
            };
        } else {
            eprintln!("Usage: kasumi-kmi-audit [--root checkout] [--emit workflow|guide]");
            return ExitCode::from(2);
        }
    }
    match run(&root.unwrap_or_else(|| PathBuf::from(".")), emit.as_deref()) {
        Ok(code) => ExitCode::from(code),
        Err(reason) => {
            println!("{{\"schema\": 1, \"status\": \"invalid_source\", \"error\": \"{reason}\"}}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod block_tests {
    use super::*;

    #[test]
    fn borrowed_range_preserves_line_edges_and_duplicate_detection() {
        let input = "jobs: # note\r\n\r\n# skip\r\n  child: value\r\nelsewhere:\r\n";
        let range = children(input, "jobs", 0).unwrap();
        assert_eq!(
            range
                .lines()
                .filter(|line| significant(line))
                .collect::<Vec<_>>(),
            ["  child: value"]
        );
        assert_eq!(
            children("jobs:\n  child: value\njobs: # duplicate", "jobs", 0),
            Err("workflow: duplicate static block")
        );
        assert_eq!(
            children("jobs: inline\nignored:", "jobs", 0),
            Err("workflow: missing static block")
        );
        assert_eq!(children("jobs:\n  last\r", "jobs", 0), Ok("  last\r"));
    }
}
