// SPDX-License-Identifier: Apache-2.0
//! Stock synthetic guest QA orchestration. No custom module or privileged interface.
#![forbid(unsafe_code)]
use kasumi_support_report::{stock_fixture, stock_serial};
use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, ExitStatus, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread::sleep,
    time::{Duration, Instant},
};

const USAGE: &str = "Usage: kasumi-stock-smoke --kernel IMAGE --busybox FILE [--log FILE] [--report FILE] [--timeout SECONDS] [--qemu PROGRAM]";
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Config {
    kernel: PathBuf,
    busybox: PathBuf,
    log: PathBuf,
    report: PathBuf,
    timeout: Duration,
    qemu: OsString,
}

fn parse() -> Result<Option<Config>, &'static str> {
    let mut values = std::collections::BTreeMap::new();
    let mut args = env::args_os().skip(1);
    while let Some(flag) = args.next() {
        let Some(flag) = flag.to_str() else {
            return Err(USAGE);
        };
        if matches!(flag, "--help" | "-h") {
            return Ok(None);
        }
        let (key, inline) = flag.split_once('=').map_or((flag, None), |(key, value)| {
            (key, Some(OsString::from(value)))
        });
        if !matches!(
            key,
            "--kernel" | "--busybox" | "--log" | "--report" | "--timeout" | "--qemu"
        ) {
            return Err(USAGE);
        }
        let value = inline.or_else(|| args.next()).ok_or(USAGE)?;
        values.insert(key.to_owned(), value);
    }
    let kernel = values.remove("--kernel").ok_or(USAGE)?.into();
    let busybox = values.remove("--busybox").ok_or(USAGE)?.into();
    let log = values
        .remove("--log")
        .unwrap_or_else(|| "qemu-smoke.log".into())
        .into();
    let report = values
        .remove("--report")
        .unwrap_or_else(|| "qemu-smoke.json".into())
        .into();
    let timeout = values
        .remove("--timeout")
        .map_or(Some(120), |n| n.to_str()?.parse().ok())
        .filter(|&n| n != 0)
        .ok_or("--timeout must be positive")?;
    let qemu = values
        .remove("--qemu")
        .unwrap_or_else(|| "qemu-system-aarch64".into());
    Ok(Some(Config {
        kernel,
        busybox,
        log,
        report,
        timeout: Duration::from_secs(timeout),
        qemu,
    }))
}

struct Temp(PathBuf);
impl Temp {
    fn in_dir(parent: &Path) -> io::Result<Self> {
        for _ in 0..128 {
            let next = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".ksn-stock-{}-{next}", std::process::id()));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no private work directory",
        ))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
fn actual_path(path: &Path) -> io::Result<PathBuf> {
    if let Ok(canonical) = path.canonicalize() {
        return Ok(canonical);
    }
    // Do not follow dangling output symlinks or further attacker-selected paths.
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path"));
    }
    Ok(parent(path)
        .canonicalize()?
        .join(path.file_name().ok_or(io::ErrorKind::InvalidInput)?))
}

fn aliases(a: &Path, b: &Path) -> io::Result<bool> {
    if actual_path(a)? == actual_path(b)? {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(a), fs::metadata(b)) {
            if a.dev() == b.dev() && a.ino() == b.ino() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn require_output(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected regular file",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn wait_for(child: &mut Child, timeout: Duration) -> io::Result<Option<ExitStatus>> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) if start.elapsed() < timeout => {
                sleep(Duration::from_millis(10).min(timeout.saturating_sub(start.elapsed())))
            }
            Ok(None) => {
                let _ = child.kill();
                child.wait()?;
                return Ok(None);
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    }
}
fn exit_value(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return -signal;
        }
    }
    1
}

fn kernel_image(kernel: &Path, work: &Path) -> Result<PathBuf, &'static str> {
    const ERROR: &str = "Cannot read the supplied stock kernel image.";
    if !fs::metadata(kernel).map_err(|_| ERROR)?.is_file() {
        return Err(ERROR);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o4000); // O_NONBLOCK on the supported Linux/Android architectures.
    }
    let mut file = options.open(kernel).map_err(|_| ERROR)?;
    if !file.metadata().map_err(|_| ERROR)?.is_file() {
        return Err(ERROR);
    }
    let mut header = Vec::new();
    (&mut file)
        .take(4)
        .read_to_end(&mut header)
        .map_err(|_| ERROR)?;
    let decompressor = if header.starts_with(b"\x1f\x8b") {
        "gzip"
    } else if header == b"\x28\xb5\x2f\xfd" {
        "zstd"
    } else {
        return Ok(kernel.to_owned());
    };
    let destination = work.join("Image");
    let out = File::create(&destination).map_err(|_| ERROR)?;
    use std::io::Seek;
    file.rewind().map_err(|_| ERROR)?;
    let mut child = Command::new(decompressor)
        .arg("-dc")
        .stdin(file)
        .stdout(out)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Cannot start the stock image decompressor.")?;
    if !wait_for(&mut child, Duration::from_secs(180))
        .map_err(|_| ERROR)?
        .map_or(false, |status| status.success())
    {
        return Err("Stock image decompression failed or timed out.");
    }
    Ok(destination)
}

fn launch(config: &Config, work: &Path) -> Result<(i32, bool, u64), &'static str> {
    let initrd = work.join("initramfs.cpio.gz");
    let output = File::create(&initrd).map_err(|_| "Cannot create stock fixture archive.")?;
    stock_fixture::build_file(&config.busybox, output)?;
    let kernel = kernel_image(&config.kernel, work)?;
    let log = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&config.log)
        .map_err(|_| "Cannot open the stock serial log.")?;
    let stderr = log
        .try_clone()
        .map_err(|_| "Cannot open the stock serial log.")?;
    let start = Instant::now();
    let mut child = Command::new(&config.qemu)
        .args([
            "-machine",
            "virt",
            "-accel",
            "tcg",
            "-cpu",
            "cortex-a72",
            "-m",
            "768",
            "-smp",
            "2",
            "-nodefaults",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-nic",
            "none",
            "-kernel",
        ])
        .arg(kernel)
        .arg("-initrd")
        .arg(initrd)
        .args(["-append", "console=ttyAMA0 rdinit=/init panic=1"])
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(stderr)
        .spawn()
        .map_err(|_| "Cannot start the stock QEMU guest.")?;
    let result = wait_for(&mut child, config.timeout)
        .map_err(|_| "Cannot wait for the stock QEMU guest.")?;
    let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok((result.map_or(1, exit_value), result.is_none(), elapsed))
}

fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temp = Temp::in_dir(parent(path))?;
    let source = temp.0.join("report");
    let mut file = File::create(&source)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(source, path)
}

fn run() -> Result<u8, &'static str> {
    let Some(config) = parse()? else {
        println!("{USAGE}");
        return Ok(0);
    };
    const PATH_ERROR: &str = "Stock inputs, log and report must use separate regular paths.";
    require_output(&config.log).map_err(|_| PATH_ERROR)?;
    require_output(&config.report).map_err(|_| PATH_ERROR)?;
    for (a, b) in [
        (&config.log, &config.report),
        (&config.log, &config.kernel),
        (&config.log, &config.busybox),
        (&config.report, &config.kernel),
        (&config.report, &config.busybox),
    ] {
        if aliases(a, b).map_err(|_| PATH_ERROR)? {
            return Err(PATH_ERROR);
        }
    }
    let guest = Temp::in_dir(&env::temp_dir())
        .map_err(|_| "Cannot create private stock guest directory.")?;
    let (json, problem, setup) = match launch(&config, &guest.0) {
        Ok((code, timeout, elapsed)) => {
            let (json, problem) =
                stock_serial::report_for_log(&config.log, code, timeout, elapsed)?;
            (json, problem, None)
        }
        Err(error) => {
            let (json, problem) = stock_serial::setup_failure();
            (json, problem, Some(error))
        }
    };
    save(&config.report, json.as_bytes()).map_err(|_| "Cannot write stock health report.")?;
    if let Some(reason) = setup {
        eprintln!("Smoke setup failed: {reason}");
        return Ok(1);
    }
    if let Some(reason) = problem {
        eprintln!("ARM64 smoke failed: {reason}. See {}", config.log.display());
        return Ok(1);
    }
    println!(
        "ARM64 smoke passed. Serial output: {}",
        config.log.display()
    );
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
