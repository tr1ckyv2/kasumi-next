// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use kasumi_support_report::stock_fixture::build_file;
use std::{env, io, path::Path, process::ExitCode};
const USAGE: &str = "Usage: kasumi-stock-initramfs --busybox FILE";

fn run() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    match args.next().as_deref().and_then(|a| a.to_str()) {
        Some("--help") | Some("-h") => {
            println!("{USAGE}");
            return Ok(());
        }
        Some("--busybox") => (),
        _ => return Err(USAGE),
    }
    let path = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE);
    }
    build_file(Path::new(&path), io::stdout().lock())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
