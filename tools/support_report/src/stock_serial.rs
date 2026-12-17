// SPDX-License-Identifier: Apache-2.0
//! Offline report generator for the stock ARM64 guest's synthetic fixture only.
#![forbid(unsafe_code)]
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

const LIMIT: usize = 16 * 1024 * 1024;
const MARKERS: [&str; 3] = [
    "KSN-SMOKE BEGIN",
    "KSN-SMOKE PASS fixture-read",
    "KSN-SMOKE END",
];
#[derive(Default)]
struct Witness {
    counts: [u8; 3],
    exact: bool,
    fixture_failed: bool,
    poweroff_failed: bool,
    fault: bool,
}

fn fold_fault_char(c: char) -> char {
    // Keep the Unicode equivalents accepted by the original ASCII regex.
    match c {
        'İ' | 'ı' => 'i',
        'ſ' => 's',
        'K' => 'k',
        c => c.to_ascii_lowercase(),
    }
}

fn has_ascii_fault(output: &[u8]) -> bool {
    for (index, &raw) in output.iter().enumerate() {
        let candidates: &[&[u8]] = match raw.to_ascii_lowercase() {
            b'k' => &[b"ernel panic", b"asan:"],
            b'u' => &[b"nable to handle kernel", b"bsan:"],
            b'b' => &[b"ug:"],
            b'c' => &[b"fi failure"],
            b'o' if index == 0
                || !(output[index - 1].is_ascii_alphanumeric() || output[index - 1] == b'_') =>
            {
                &[b"ops:"]
            }
            _ => continue,
        };
        let rest = &output[index + 1..];
        if candidates.iter().any(|suffix| {
            rest.get(..suffix.len())
                .map_or(false, |prefix| prefix.eq_ignore_ascii_case(suffix))
        }) {
            return true;
        }
    }
    false
}

fn has_fault(output: &str) -> bool {
    if output.is_ascii() {
        return has_ascii_fault(output.as_bytes());
    }
    has_unicode_fault(output)
}

fn has_unicode_fault(output: &str) -> bool {
    let mut previous = None;
    let mut chars = output.chars();
    while let Some(raw) = chars.next() {
        let head = fold_fault_char(raw);
        // Compare only at candidate starts. No lowercased copy of the log is needed.
        let candidates: &[&str] = match head {
            'k' => &["ernel panic", "asan:"],
            'u' => &["nable to handle kernel", "bsan:"],
            'b' => &["ug:"],
            'c' => &["fi failure"],
            'o' if !previous.map_or(false, |c: char| c.is_alphanumeric() || c == '_') => &["ops:"],
            _ => &[],
        };
        if candidates.iter().any(|suffix| {
            let mut rest = chars.clone();
            suffix
                .bytes()
                .all(|wanted| rest.next().map(fold_fault_char) == Some(char::from(wanted)))
        }) {
            return true;
        }
        previous = Some(head);
    }
    false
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

pub fn setup_failure() -> (String, Option<String>) {
    report(Witness::default(), None, false, None, true, false)
}

pub fn report_for_log(
    path: &Path,
    code: i32,
    timeout: bool,
    elapsed: u64,
) -> Result<(String, Option<String>), &'static str> {
    let raw = read_log(path).map_err(|_| "Cannot read stock serial log.")?;
    let data = raw.as_deref().map_or_else(Witness::default, |raw| {
        witness(&String::from_utf8_lossy(raw))
    });
    Ok(report(
        data,
        Some(code),
        timeout,
        Some(elapsed),
        false,
        raw.is_none(),
    ))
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
    fn reference_fault(output: &str) -> bool {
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

    #[test]
    fn allocation_free_fault_scan_matches_folded_reference() {
        let markers = [
            "Kernel panic",
            "unable to handle kernel",
            "BUG:",
            "kasan:",
            "ubSan:",
            "CFI failure",
            "OoPS:",
            "Kernel PANİC",
            "kaſan:",
            "Oopſ:",
            "CFı faİlure",
            "kernel\npanic",
            "KERnel pani",
            "Oop",
            "oops",
            "bu",
            "unabl",
            "Kß",
        ];
        let neighbors = [
            "", ".", "_", "x", "猫", "é", "K", "\u{301}", "²", "🐈", "\n", "\0",
        ];
        for marker in markers {
            for left in neighbors {
                for right in neighbors {
                    let text = format!("{left}{marker}{right}");
                    assert_eq!(has_fault(&text), reference_fault(&text), "{text:?}");
                }
            }
        }
        let no_fault = "initializing buffer, clock ✅ ı\nOop no colon\n".repeat(4096);
        for text in [no_fault.clone(), no_fault + "Kernel panic"] {
            assert_eq!(has_fault(&text), reference_fault(&text));
        }
    }
}

#[cfg(test)]
mod ascii_fast_tests {
    use super::*;

    #[test]
    fn every_ascii_boundary_and_marker_prefix_matches_unicode_scanner() {
        for before in 0..=127u8 {
            for marker in [
                "Kernel panic",
                "KaSaN:",
                "UNABLE TO HANDLE KERNEL",
                "UBSan:",
                "bUg:",
                "CFI Failure",
                "OOPS:",
            ] {
                for prefix_len in 0..=marker.len() {
                    let input = format!("{}{}", char::from(before), &marker[..prefix_len]);
                    assert_eq!(
                        has_ascii_fault(input.as_bytes()),
                        has_unicode_fault(&input),
                        "{input:?}"
                    );
                }
            }
        }
    }
}
