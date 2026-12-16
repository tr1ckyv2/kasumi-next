//! Benchmarks the offline CLIs without invoking Python or accessing declared paths.
use kasumi_mount_preview::raw_digest;
use std::error::Error;
use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const LIMIT: usize = 1024 * 1024;
const OUTPUT_LIMIT: u64 = 16 * LIMIT as u64;
const SIZES: [usize; 3] = [1000, 5000, 10_000];
const TOOLS: [&str; 2] = ["kasumi-mount-preview", "kasumi-boot-result"];

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        for attempt in 0..16 {
            let path = std::env::temp_dir().join(format!(
                "kasumi-bench-{}-{nonce}-{attempt}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err("unable to create a private benchmark directory".into())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(directory: &Path, size: usize) -> Result<(usize, usize)> {
    let mut plan = String::from(r#"{"schema":1,"operations":["#);
    let mut observations = String::new();
    for i in 0..size {
        let kind = i % 4;
        let module = ["qa-a", "qa-b", "qa-c", "qa-a"][kind];
        let suffix = [
            r"/same \ud83d\udca1",
            r"/same \ud83d\udca1",
            "/ancestor",
            "/ancestor/child",
        ][kind];
        let row = format!(
            r#""module":"{module}","target":"/synthetic/p{:05}{suffix}""#,
            i / 4
        );
        if i != 0 {
            plan.push(',');
        }
        plan.push_str(&format!("{{{row}}}"));
        if i % 2 == 0 {
            let (state, reason) = match i % 6 {
                0 => ("failed", "io_error"),
                2 => ("skipped", "conflict"),
                _ => ("applied", "verified"),
            };
            if i != 0 {
                observations.push(',');
            }
            observations.push_str(&format!(
                r#"{{{row},"state":"{state}","reason":"{reason}"}}"#
            ));
        }
    }
    plan.push_str("]}");
    let evidence = format!(
        r#"{{"schema":1,"boot_id":"benchmark-boot","plan_sha256":"{}","observations":[{observations}]}}"#,
        raw_digest(plan.as_bytes())
    );
    if plan.len().max(evidence.len()) > LIMIT {
        return Err("synthetic input exceeds the offline byte limit".into());
    }
    fs::write(directory.join("plan.json"), &plan)?;
    fs::write(directory.join("observations.json"), &evidence)?;
    Ok((plan.len(), evidence.len()))
}

fn timed(directory: &Path, bin: &Path, tool: usize) -> Result<(Duration, Vec<u8>)> {
    let mut command = Command::new(bin.join(TOOLS[tool]));
    if tool == 0 {
        command.stdin(File::open(directory.join("plan.json"))?);
    } else {
        command
            .arg(directory.join("plan.json"))
            .arg(directory.join("observations.json"))
            .args(["--boot-id", "benchmark-boot"])
            .stdin(Stdio::null());
    }
    let output = directory.join("report.json");
    command.stdout(File::create(&output)?).stderr(Stdio::null());
    let start = Instant::now();
    let mut child = command.spawn()?;
    let deadline = Duration::from_secs(20);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < deadline => {
                std::thread::sleep(Duration::from_micros(250))
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                result?;
                return Err(format!("{} timed out", TOOLS[tool]).into());
            }
        }
    };
    if status.code() != Some(1) {
        return Err(format!(
            "{} exited with {status}; expected conflict or unknown",
            TOOLS[tool]
        )
        .into());
    }
    let mut report = Vec::new();
    File::open(output)?
        .take(OUTPUT_LIMIT + 1)
        .read_to_end(&mut report)?;
    if report.is_empty() || report.len() as u64 > OUTPUT_LIMIT {
        return Err("benchmark report is empty or too large".into());
    }
    Ok((start.elapsed(), report))
}

fn median_ms(samples: &mut [Duration]) -> f64 {
    samples.sort_unstable();
    let middle = samples.len() / 2;
    let median = if samples.len() % 2 == 0 {
        (samples[middle - 1].as_secs_f64() + samples[middle].as_secs_f64()) / 2.0
    } else {
        samples[middle].as_secs_f64()
    };
    median * 1000.0
}

fn run() -> Result<()> {
    let mut current = None;
    let mut previous = None;
    let mut trials = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--help") => {
                println!("kasumi-plan-bench --rust-bin-dir DIR [--previous-rust-bin-dir DIR] [--trials 1..25]");
                return Ok(());
            }
            Some("--rust-bin-dir") if current.is_none() => {
                current = Some(fs::canonicalize(
                    args.next().ok_or("missing current directory")?,
                )?);
            }
            Some("--previous-rust-bin-dir") if previous.is_none() => {
                previous = Some(fs::canonicalize(
                    args.next().ok_or("missing baseline directory")?,
                )?);
            }
            Some("--trials") if trials.is_none() => {
                trials = Some(
                    args.next()
                        .and_then(|arg| arg.to_str()?.parse::<usize>().ok())
                        .filter(|n| (1..=25).contains(n))
                        .ok_or("--trials expects 1 through 25")?,
                );
            }
            _ => return Err(format!("unexpected or duplicate argument {flag:?}").into()),
        }
    }
    let trials = trials.unwrap_or(9);
    let current = current.ok_or("--rust-bin-dir is required")?;
    let directory = Scratch::new()?;
    let mut rows = Vec::new();
    for size in SIZES {
        let (plan_bytes, evidence_bytes) = fixture(&directory.0, size)?;
        for (tool, name) in TOOLS.iter().enumerate() {
            let mut samples = Vec::with_capacity(trials);
            let mut baseline_samples = Vec::with_capacity(trials);
            let mut reference = Vec::new();
            for i in 0..trials {
                if i % 2 != 0 {
                    if let Some(path) = &previous {
                        let (elapsed, report) = timed(&directory.0, path, tool)?;
                        if report != reference {
                            return Err(
                                format!("{name} baseline report differs ({size} rows)").into()
                            );
                        }
                        baseline_samples.push(elapsed);
                    }
                }
                let (elapsed, report) = timed(&directory.0, &current, tool)?;
                if i == 0 {
                    reference = report;
                } else if report != reference {
                    return Err(
                        format!("{name} report changed between trials ({size} rows)").into(),
                    );
                }
                samples.push(elapsed);
                if i % 2 == 0 {
                    if let Some(path) = &previous {
                        let (elapsed, report) = timed(&directory.0, path, tool)?;
                        if report != reference {
                            return Err(
                                format!("{name} baseline report differs ({size} rows)").into()
                            );
                        }
                        baseline_samples.push(elapsed);
                    }
                }
            }
            let baseline = if baseline_samples.is_empty() {
                String::new()
            } else {
                format!(
                    r#","previous_rust":{:.3}"#,
                    median_ms(&mut baseline_samples)
                )
            };
            let observations = if tool == 0 { 0 } else { evidence_bytes };
            rows.push(format!(
                r#"{{"operations":{size},"tool":"{name}","plan_bytes":{plan_bytes},"observation_bytes":{observations},"report_sha256":"{}","median_ms":{{"rust":{:.3}{baseline}}}}}"#,
                raw_digest(&reference), median_ms(&mut samples)
            ));
        }
    }
    println!(
        r#"{{"trials":{trials},"scope":"synthetic offline whole process","previous_rust_compared":{},"runs":[{}]}}"#,
        previous.is_some(),
        rows.join(",")
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Benchmark failed: {error}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_uses_middle_or_average() {
        let ms = Duration::from_millis;
        assert_eq!(median_ms(&mut [ms(9), ms(1), ms(3)]), 3.0);
        assert_eq!(median_ms(&mut [ms(9), ms(1), ms(3), ms(5)]), 4.0);
    }

    #[test]
    fn fixture_is_deterministic_and_input_sized() {
        let scratch = Scratch::new().unwrap();
        for size in SIZES {
            let lengths = fixture(&scratch.0, size).unwrap();
            let first = fs::read(scratch.0.join("plan.json")).unwrap();
            let evidence = fs::read_to_string(scratch.0.join("observations.json")).unwrap();
            assert_eq!((first.len(), evidence.len()), lengths);
            assert!(evidence.contains(&raw_digest(&first)));
            assert!(String::from_utf8_lossy(&first).contains(r"\ud83d\udca1"));
            fixture(&scratch.0, size).unwrap();
            assert_eq!(fs::read(scratch.0.join("plan.json")).unwrap(), first);
        }
    }
}
