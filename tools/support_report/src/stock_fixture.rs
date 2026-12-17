// SPDX-License-Identifier: Apache-2.0
//! Build only the harmless stock QEMU fixture archive, never a live module.
#![forbid(unsafe_code)]
use std::{
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::Path,
};

const LIMIT: usize = 16 * 1024 * 1024;
const INIT: &[u8] = include_bytes!("../../qemu_smoke/stock_fixture_init.sh");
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

fn append_header(
    cpio: &mut Vec<u8>,
    name: &str,
    mode: u32,
    data_len: usize,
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
        data_len as u32,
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
    let header_len = header.len() + name.len() + 1;
    cpio.resize(cpio.len() + ((4 - (header_len & 3)) & 3), 0);
}

fn archive_envelope(busybox: &[u8]) -> (Vec<u8>, Vec<u8>) {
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
    let (mut before, mut after) = (Vec::new(), Vec::new());
    let mut envelope = &mut before;
    for (index, (name, mode, data, rdev)) in entries.into_iter().enumerate() {
        append_header(envelope, name, mode, data.len(), index + 1, rdev);
        if name == "bin/busybox" {
            // The validated payload stays in its original buffer. Its padding
            // comes first in the suffix, whose next header is then aligned.
            envelope = &mut after;
            envelope.resize((4 - (data.len() & 3)) & 3, 0);
        } else {
            envelope.extend_from_slice(data);
            let padding = (4 - (data.len() & 3)) & 3;
            envelope.resize(envelope.len() + padding, 0);
        }
    }
    (before, after)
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

// Eight lookup lanes remove the byte-by-byte dependency chain for large
// stored gzip blocks. The first table still handles the final short block.
const fn crc_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0; 256]; 8];
    tables[0] = crc_table();
    let mut lane = 1;
    while lane < 8 {
        let mut index = 0;
        while index < 256 {
            let prev = tables[lane - 1][index];
            tables[lane][index] = (prev >> 8) ^ tables[0][(prev & 255) as usize];
            index += 1;
        }
        lane += 1;
    }
    tables
}

fn crc32_update(mut state: u32, raw: &[u8]) -> u32 {
    const T: [[u32; 256]; 8] = crc_tables();
    let mut bytes = raw.chunks_exact(8);
    for block in &mut bytes {
        let start =
            (state ^ u32::from_le_bytes([block[0], block[1], block[2], block[3]])).to_le_bytes();
        state = T[7][usize::from(start[0])]
            ^ T[6][usize::from(start[1])]
            ^ T[5][usize::from(start[2])]
            ^ T[4][usize::from(start[3])]
            ^ T[3][usize::from(block[4])]
            ^ T[2][usize::from(block[5])]
            ^ T[1][usize::from(block[6])]
            ^ T[0][usize::from(block[7])];
    }
    bytes.remainder().iter().fold(state, |crc, byte| {
        (crc >> 8) ^ T[0][((crc as u8) ^ byte) as usize]
    })
}

fn gzip_stored(parts: &[&[u8]], mut out: impl Write) -> io::Result<()> {
    // Chunk the concatenation, not each slice, to keep the old wire bytes.
    let size: usize = parts.iter().map(|part| part.len()).sum();
    let mut remaining = size;
    let mut spans = parts.iter().copied().filter(|span| !span.is_empty());
    let mut span = spans.next().unwrap_or_default();
    let mut crc = !0u32;
    out.write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255])?;
    loop {
        let mut pending = remaining.min(usize::from(u16::MAX));
        let len = pending as u16;
        remaining -= pending;
        out.write_all(&[u8::from(remaining == 0)])?;
        out.write_all(&len.to_le_bytes())?;
        out.write_all(&(!len).to_le_bytes())?;
        while pending != 0 {
            if span.is_empty() {
                span = spans.next().expect("known archive size");
            }
            let piece_len = pending.min(span.len());
            let (piece, rest) = span.split_at(piece_len);
            out.write_all(piece)?;
            crc = crc32_update(crc, piece);
            span = rest;
            pending -= piece_len;
        }
        if remaining == 0 {
            break;
        }
    }
    out.write_all(&(!crc).to_le_bytes())?;
    out.write_all(&(size as u32).to_le_bytes())?;
    out.flush()
}

pub fn build_file(path: &Path, out: impl Write) -> Result<(), &'static str> {
    let busybox = read_busybox(path)?;
    let (before, after) = archive_envelope(&busybox);
    gzip_stored(&[&before, &busybox, &after], out)
        .map_err(|_| "Cannot write the stock fixture archive.")
}

#[cfg(test)]
mod tests {
    #[test]
    fn slicing_crc_matches_the_bitwise_reference_across_any_split() {
        fn reference(mut crc: u32, input: &[u8]) -> u32 {
            for &byte in input {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0xedb8_8320 * (crc & 1));
                }
            }
            crc
        }
        let data: Vec<_> = (0..=257u32)
            .map(|i| (i.wrapping_mul(0x1fe15e35) >> 9) as u8)
            .collect();
        for initial in [0, !0, 0x1234_5678] {
            for end in 0..=data.len() {
                let bytes = &data[..end];
                let expected = reference(initial, bytes);
                assert_eq!(crc32_update(initial, bytes), expected);
                for split in 0..=end {
                    let (prefix, suffix) = bytes.split_at(split);
                    assert_eq!(
                        crc32_update(crc32_update(initial, prefix), suffix),
                        expected
                    );
                }
            }
        }
    }

    use super::*;
    #[test]
    fn crc_check_vector() {
        assert_eq!(!crc32_update(!0, b""), 0);
        assert_eq!(!crc32_update(!0, b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn spans_do_not_change_gzip_blocks_or_trailer() {
        let bytes: Vec<_> = (0..=255)
            .cycle()
            .take(2 * usize::from(u16::MAX) + 1)
            .collect();
        for len in [0, 1, 65_534, 65_535, 65_536, 131_070, 131_071] {
            let mut wire = Vec::new();
            gzip_stored(&[&bytes[..len]], &mut wire).unwrap();
            for cut in [0, len / 2, len.saturating_sub(1), len] {
                let mut split = Vec::new();
                gzip_stored(
                    &[&[], &bytes[..cut], &[], &bytes[cut..len], &[]],
                    &mut split,
                )
                .unwrap();
                assert_eq!(wire, split, "len={len}, cut={cut}");
            }
        }
    }
}
