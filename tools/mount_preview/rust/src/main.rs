// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use kasumi_mount_preview::{parse, quote, read, read_file, report, Result};
use std::{env, io, path::PathBuf, process::ExitCode};

const USAGE: &str =
    "Usage: kasumi-mount-preview [--baseline PLAN] [--fail-on-regression] < current.json";

fn execute() -> Result<u8> {
    let mut old_path: Option<PathBuf> = None;
    let mut fail = false;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" {
            println!("{USAGE}");
            return Ok(0);
        } else if arg == "--baseline" && old_path.is_none() {
            old_path = Some(args.next().ok_or(USAGE)?.into());
        } else if arg == "--fail-on-regression" && !fail {
            fail = true;
        } else {
            return Err(USAGE);
        }
    }
    if fail && old_path.is_none() {
        return Err(USAGE);
    }
    let diagnostic = |message, stage| {
        let input = if old_path.is_some() {
            format!(",\"input\":\"{stage}\"")
        } else {
            String::new()
        };
        println!("{{\"schema\":1,\"status\":\"invalid_plan\",\"error\":{},\"live_mounts\":\"not_inspected\"{input}}}", quote(message));
        2
    };
    let old = match old_path
        .as_deref()
        .map(|p| parse(&read_file(p, "baseline")?))
        .transpose()
    {
        Ok(old) => old,
        Err(e) => return Ok(diagnostic(e, "baseline")),
    };
    let plan = match read(io::stdin().lock()) {
        Ok(plan) => plan,
        Err(e) => return Ok(diagnostic(e, "current")),
    };
    let (json, findings) = report(&plan, old.as_ref(), fail);
    println!("{json}");
    Ok(u8::from(findings))
}

fn main() -> ExitCode {
    match execute() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
