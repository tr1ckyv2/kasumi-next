// SPDX-License-Identifier: Apache-2.0
//! Offline report generator for the stock ARM64 guest's synthetic fixture only.
#![forbid(unsafe_code)]
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

const LIMIT: usize = 16 * 1024 * 1024;
const MARKERS: [&str; 3] = [
    "KSN-SMOKE BEGIN",
    "KSN-SMOKE PASS fixture-read",
    "KSN-SMOKE END",
];
const USAGE: &str = "Usage: kasumi-qemu-serial (--setup-failed | --log FILE --returncode CODE --elapsed-ms MS [--timed-out])";

#[derive(Default)]
struct Witness {
    counts: [u8; 3],
    exact: bool,
    fixture_failed: bool,
    poweroff_failed: bool,
    fault: bool,
}

fn has_fault(output: &str) -> bool {
    // Python's Unicode case-insensitive ASCII-regex matching includes these
    // single-character equivalents; it does not expand full case folds.
    let folded: String = output
        .chars()
        .map(|c| match c {
            'İ' | 'ı' => 'i',
            'ſ' => 's',
            'K' => 'k',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    let literals = [
        "kernel panic",
        "unable to handle kernel",
        "bug:",
        "kasan:",
        "ubsan:",
        "cfi failure",
    ];
    literals.iter().any(|literal| folded.contains(literal))
        || folded.match_indices("oops:").any(|(pos, _)| {
            !folded[..pos]
                .chars()
                .next_back()
                .map_or(false, |c| c.is_alphanumeric() || c == '_')
        })
}

fn witness(output: &str) -> Witness {
    let split_line = |c| {
        matches!(
            c,
            '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
        )
    };
    let trim = |c: char| c.is_whitespace() || matches!(c, '\x1c'..='\x1f');
    let mut result = Witness {
        fault: has_fault(output),
        ..Witness::default()
    };
    let mut matches_order = true;
    let mut seen = 0;
    for line in output.split(split_line).map(|line| line.trim_matches(trim)) {
        if !line.starts_with("KSN-SMOKE ") {
            continue;
        }
        if MARKERS.get(seen) != Some(&line) {
            matches_order = false;
        }
        seen += 1;
        if let Some(index) = MARKERS.iter().position(|marker| line == *marker) {
            result.counts[index] = result.counts[index].saturating_add(1);
        } else if line == "KSN-SMOKE FAIL fixture-read" {
            result.fixture_failed = true;
        } else if line == "KSN-SMOKE FAIL poweroff" {
            result.poweroff_failed = true;
        }
    }
    result.exact = matches_order && seen == MARKERS.len();
    result
}

fn read_log(path: &Path) -> io::Result<Option<Vec<u8>>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected regular serial log",
        ));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // Avoid blocking if a FIFO replaces the pathname after the first check.
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o4000); // asm-generic O_NONBLOCK
    }
    let reader = options.open(path)?;
    if !reader.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected regular serial log",
        ));
    }
    let mut raw = Vec::new();
    reader.take((LIMIT + 1) as u64).read_to_end(&mut raw)?;
    Ok((raw.len() <= LIMIT).then_some(raw))
}

fn report(
    data: Witness,
    code: Option<i32>,
    timeout: bool,
    elapsed: Option<u64>,
    setup: bool,
    oversized: bool,
) -> (String, Option<String>) {
    let problem = if setup {
        Some("guest setup failed".to_owned())
    } else if timeout {
        Some("QEMU timed out".to_owned())
    } else if let Some(code) = code.filter(|code| *code != 0) {
        Some(format!("QEMU exited with status {code}"))
    } else if oversized {
        Some("serial log exceeds 16 MiB".to_owned())
    } else if data.fault {
        Some("kernel fault in serial output".to_owned())
    } else if !data.exact {
        Some("missing, failed, repeated, or out-of-order guest checks".to_owned())
    } else {
        None
    };
    let count_result = |i: usize| match data.counts[i] {
        0 => "unmeasured",
        1 => "passed",
        _ => "failed",
    };
    let fixture = if data.fixture_failed {
        "failed"
    } else {
        count_result(1)
    };
    let shutdown = if timeout || code.map_or(false, |c| c != 0) || data.poweroff_failed {
        "failed"
    } else if code == Some(0) && data.exact && !data.fault {
        "passed"
    } else {
        "unmeasured"
    };
    let scan = if data.fault {
        "failed"
    } else if code == Some(0) && data.exact && !timeout {
        "passed"
    } else {
        "unmeasured"
    };
    let status = if problem.is_some() {
        "failed"
    } else {
        "passed"
    };
    // All interpolated strings are fixed verdicts or formatted integers.
    let reason = problem
        .as_ref()
        .map_or_else(|| "null".into(), |s| format!("\"{s}\""));
    let elapsed = elapsed.map_or_else(|| "null".into(), |ms| ms.to_string());
    let json = format!("{{\n  \"schema\": 1,\n  \"target\": \"stock-arm64-qemu\",\n  \"status\": \"{status}\",\n  \"reason\": {reason},\n  \"checks\": {{\n    \"guest_init\": \"{}\",\n    \"fixture_read\": \"{fixture}\",\n    \"guest_end\": \"{}\",\n    \"clean_shutdown\": \"{shutdown}\",\n    \"kernel_fault_scan\": \"{scan}\"\n  }},\n  \"qemu_wall_ms\": {elapsed},\n  \"kasumi_runtime\": \"unmeasured\"\n}}\n",
        count_result(0), count_result(2));
    (json, problem)
}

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
    let raw = if setup && log.is_none() && code.is_none() && elapsed.is_none() && !timeout {
        Some(Vec::new())
    } else if !setup && code.is_some() && elapsed.is_some() {
        read_log(Path::new(&log.ok_or(USAGE)?)).map_err(|_| "Cannot read stock serial log.")?
    } else {
        return Err(USAGE);
    };
    let data = raw.as_deref().map_or_else(Witness::default, |raw| {
        witness(&String::from_utf8_lossy(raw))
    });
    let (json, problem) = report(data, code, timeout, elapsed, setup, raw.is_none());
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stock_markers_and_fault_boundaries() {
        let clean =
            "KSN-SMOKE BEGIN\r\n\u{a0}KSN-SMOKE PASS fixture-read\u{a0}\u{2028}KSN-SMOKE END\n";
        assert!(witness(clean).exact);
        assert!(!witness(&format!("{clean}KSN-SMOKE END")).exact);
        assert!(has_fault("note: OOPS:"));
        assert!(!has_fault("note: xOops:"));
        assert!(has_fault("Kernel panıc"));
    }
}
