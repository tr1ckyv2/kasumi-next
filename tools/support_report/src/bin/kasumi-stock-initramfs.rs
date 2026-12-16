// SPDX-License-Identifier: Apache-2.0
//! Build only the harmless stock QEMU fixture archive, never a live module.
#![forbid(unsafe_code)]
use std::{
    env,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

const LIMIT: usize = 16 * 1024 * 1024;
const USAGE: &str = "Usage: kasumi-stock-initramfs --busybox FILE";
const INIT: &[u8] = include_bytes!("../../../qemu_smoke/stock_fixture_init.sh");
const FIXTURE: &[u8] = b"{\"fixture\":\"kasumi-next-smoke\"}\n";

fn read_busybox(path: &Path) -> Result<Vec<u8>, &'static str> {
    const INPUT: &str = "Cannot read a regular ARM64 BusyBox file.";
    if !fs::metadata(path).map_err(|_| INPUT)?.is_file() {
        return Err(INPUT);
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o4000); // asm-generic O_NONBLOCK, in case the path is replaced by a FIFO
    }
    let file = options.open(path).map_err(|_| INPUT)?;
    let metadata = file.metadata().map_err(|_| INPUT)?;
    if !metadata.is_file() {
        return Err(INPUT);
    }
    if metadata.len() > LIMIT as u64 {
        return Err("BusyBox exceeds 16 MiB.");
    }
    let mut raw = Vec::new();
    file.take((LIMIT + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| INPUT)?;
    if raw.len() > LIMIT {
        return Err("BusyBox exceeds 16 MiB.");
    }
    // Preserve the old ARM64/little-endian ELF check. It does not prove static linkage.
    if raw.get(..6) != Some(b"\x7fELF\x02\x01") || raw.get(18..20) != Some(b"\xb7\0") {
        return Err("Provide a static ARM64 BusyBox binary.");
    }
    Ok(raw)
}

fn append_entry(
    cpio: &mut Vec<u8>,
    name: &str,
    mode: u32,
    data: &[u8],
    inode: usize,
    rdev: (u32, u32),
) {
    let fields = [
        inode as u32,
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        rdev.0,
        rdev.1,
        name.len() as u32 + 1,
        0,
    ];
    let mut header = String::from("070701");
    for field in fields {
        write!(header, "{field:08x}").expect("String write");
    }
    cpio.extend_from_slice(header.as_bytes());
    cpio.extend_from_slice(name.as_bytes());
    cpio.push(0);
    cpio.resize((cpio.len() + 3) & !3, 0);
    cpio.extend_from_slice(data);
    cpio.resize((cpio.len() + 3) & !3, 0);
}

fn archive(busybox: &[u8]) -> Vec<u8> {
    let entries = [
        ("bin", 0o040755, &b""[..], (0, 0)),
        ("dev", 0o040755, &b""[..], (0, 0)),
        ("fixtures", 0o040555, &b""[..], (0, 0)),
        ("dev/console", 0o020600, &b""[..], (5, 1)),
        ("bin/busybox", 0o100755, busybox, (0, 0)),
        ("fixtures/sample.json", 0o100444, FIXTURE, (0, 0)),
        ("init", 0o100755, INIT, (0, 0)),
        ("TRAILER!!!", 0, &b""[..], (0, 0)),
    ];
    let mut cpio = Vec::with_capacity(busybox.len() + 2048);
    for (index, (name, mode, data, rdev)) in entries.into_iter().enumerate() {
        append_entry(&mut cpio, name, mode, data, index + 1, rdev);
    }
    cpio
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ 0xedb8_8320
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

fn crc32(raw: &[u8]) -> u32 {
    const TABLE: [u32; 256] = crc_table();
    !raw.iter().fold(!0_u32, |crc, byte| {
        (crc >> 8) ^ TABLE[((crc as u8) ^ byte) as usize]
    })
}

fn gzip_stored(raw: &[u8], mut out: impl Write) -> io::Result<()> {
    // Deterministic gzip with RFC 1951 stored (uncompressed) DEFLATE blocks.
    // Retain the previous wire codec without an executable/dependency bridge.
    out.write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255])?;
    let mut chunks = raw.chunks(u16::MAX as usize).peekable();
    if chunks.peek().is_none() {
        out.write_all(&[1, 0, 0, 255, 255])?;
    }
    while let Some(chunk) = chunks.next() {
        let len = chunk.len() as u16;
        out.write_all(&[u8::from(chunks.peek().is_none())])?;
        out.write_all(&len.to_le_bytes())?;
        out.write_all(&(!len).to_le_bytes())?;
        out.write_all(chunk)?;
    }
    out.write_all(&crc32(raw).to_le_bytes())?;
    out.write_all(&(raw.len() as u32).to_le_bytes())?;
    out.flush()
}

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
    let cpio = archive(&read_busybox(Path::new(&path))?);
    gzip_stored(&cpio, io::stdout().lock()).map_err(|_| "Cannot write the stock fixture archive.")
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc_check_vector() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
