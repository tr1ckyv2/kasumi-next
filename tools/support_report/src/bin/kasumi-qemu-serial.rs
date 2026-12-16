// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use kasumi_support_report::stock_serial::{report_for_log, setup_failure};
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "Usage: kasumi-qemu-serial (--setup-failed | --log FILE --returncode CODE --elapsed-ms MS [--timed-out])";

fn run() -> Result<u8, &'static str> {
    let mut args = env::args_os().skip(1);
    let (mut log, mut code, mut elapsed): (Option<OsString>, Option<i32>, Option<u64>) =
        (None, None, None);
    let (mut timeout, mut setup) = (false, false);
    while let Some(arg) = args.next() {
        match arg.to_str().ok_or(USAGE)? {
            "--log" if log.is_none() => log = Some(args.next().ok_or(USAGE)?),
            "--returncode" if code.is_none() => {
                code = Some(
                    args.next()
                        .and_then(|n| n.to_str()?.parse().ok())
                        .ok_or(USAGE)?,
                )
            }
            "--elapsed-ms" if elapsed.is_none() => {
                elapsed = Some(
                    args.next()
                        .and_then(|n| n.to_str()?.parse().ok())
                        .ok_or(USAGE)?,
                )
            }
            "--timed-out" if !timeout => timeout = true,
            "--setup-failed" if !setup => setup = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            _ => return Err(USAGE),
        }
    }
    let (json, problem) = match (setup, log.as_deref(), code, elapsed) {
        (true, None, None, None) if !timeout => setup_failure(),
        (false, Some(log), Some(code), Some(elapsed)) => {
            report_for_log(Path::new(log), code, timeout, elapsed)?
        }
        _ => return Err(USAGE),
    };
    io::stdout()
        .lock()
        .write_all(json.as_bytes())
        .map_err(|_| "Cannot write stock health report.")?;
    if let Some(problem) = problem {
        eprintln!("{problem}");
        return Ok(1);
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
