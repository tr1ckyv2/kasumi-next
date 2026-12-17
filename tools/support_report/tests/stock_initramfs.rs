// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const ELF: &[u8] = b"\x7fELF\x02\x01\0\0\0\0\0\0\0\0\0\0\0\0\xb7\0";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "kasumi-stock-initramfs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kasumi-stock-initramfs"))
        .arg("--busybox")
        .arg(path)
        .output()
        .unwrap()
}

fn unpack_stored_gzip(wire: &[u8]) -> (Vec<u8>, Vec<usize>) {
    assert_eq!(&wire[..10], &[31, 139, 8, 0, 0, 0, 0, 0, 0, 255]);
    let mut offset = 10;
    let mut sizes = Vec::new();
    let mut payload = Vec::new();
    loop {
        let flag = wire[offset];
        assert!(flag == 0 || flag == 1, "not a stored, byte-aligned block");
        let size = u16::from_le_bytes(wire[offset + 1..offset + 3].try_into().unwrap());
        let complement = u16::from_le_bytes(wire[offset + 3..offset + 5].try_into().unwrap());
        assert_eq!(size, !complement);
        sizes.push(usize::from(size));
        offset += 5;
        payload.extend_from_slice(&wire[offset..offset + usize::from(size)]);
        offset += usize::from(size);
        if flag == 1 {
            break;
        }
    }
    let mut crc = u32::MAX;
    for &byte in &payload {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ ((crc & 1).wrapping_neg() & 0xedb8_8320);
        }
    }
    assert_eq!(wire.len() - offset, 8, "exactly one gzip member");
    assert_eq!(wire[offset..offset + 4], (!crc).to_le_bytes());
    assert_eq!(wire[offset + 4..], (payload.len() as u32).to_le_bytes());
    (payload, sizes)
}

fn assert_newc(mut remaining: &[u8], busybox: &[u8]) {
    type Entry<'a> = (&'a str, u32, &'a [u8], (u32, u32));
    let entries: [Entry<'_>; 8] = [
        ("bin", 0o040755, b"", (0, 0)),
        ("dev", 0o040755, b"", (0, 0)),
        ("fixtures", 0o040555, b"", (0, 0)),
        ("dev/console", 0o020600, b"", (5, 1)),
        ("bin/busybox", 0o100755, busybox, (0, 0)),
        (
            "fixtures/sample.json",
            0o100444,
            b"{\"fixture\":\"kasumi-next-smoke\"}\n",
            (0, 0),
        ),
        (
            "init",
            0o100755,
            include_bytes!("../../qemu_smoke/stock_fixture_init.sh"),
            (0, 0),
        ),
        ("TRAILER!!!", 0, b"", (0, 0)),
    ];
    let round = |n: usize| n + (4 - n % 4) % 4;
    for (index, (name, mode, content, (major, minor))) in entries.into_iter().enumerate() {
        assert_eq!(&remaining[..6], b"070701");
        let mut fields = [0; 13];
        for (slot, hex) in fields.iter_mut().zip(remaining[6..110].chunks_exact(8)) {
            *slot = u32::from_str_radix(std::str::from_utf8(hex).unwrap(), 16).unwrap();
        }
        assert_eq!(
            fields,
            [
                index as u32 + 1,
                mode,
                0,
                0,
                1,
                0,
                content.len() as u32,
                0,
                0,
                major,
                minor,
                name.len() as u32 + 1,
                0,
            ],
            "{name}"
        );
        let name_end = 110 + name.len();
        assert_eq!(&remaining[110..name_end], name.as_bytes());
        let data_start = round(name_end + 1);
        assert!(remaining[name_end..data_start].iter().all(|&b| b == 0));
        let data_end = data_start + content.len();
        assert_eq!(&remaining[data_start..data_end], content);
        let entry_end = data_start + round(content.len());
        assert!(remaining[data_end..entry_end].iter().all(|&b| b == 0));
        remaining = &remaining[entry_end..];
    }
    assert!(remaining.is_empty(), "unexpected bytes after trailer");
}

#[test]
fn deterministic_archive_has_exact_newc_contents_and_valid_gzip() {
    let dir = Scratch::new();
    let input = dir.0.join("synthetic-arm64");
    for len in [20, 21, 22, 23, 4096, 65_535, 65_536, 196_608] {
        let mut bytes = ELF.to_vec();
        bytes.extend((0u8..=255).cycle().take(len - ELF.len()));
        fs::write(&input, &bytes).unwrap();
        let output = invoke(&input);
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(output.stderr.is_empty());
        assert_eq!(invoke(&input).stdout, output.stdout);
        let (archive, sizes) = unpack_stored_gzip(&output.stdout);
        assert_eq!(
            sizes,
            archive
                .chunks(usize::from(u16::MAX))
                .map(<[u8]>::len)
                .collect::<Vec<_>>()
        );
        assert_newc(&archive, &bytes);
    }
}

#[test]
fn invalid_input_keeps_exit_code_and_does_not_leak_paths() {
    let dir = Scratch::new();
    let input = dir.0.join("PRIVATE_INPUT");
    let check = |output: Output, diagnostic: &str| {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, format!("{diagnostic}\n").as_bytes());
    };
    let unreadable = "Cannot read a regular ARM64 BusyBox file.";
    check(invoke(&input), unreadable);
    check(invoke(&dir.0), unreadable);
    let mut wrong_machine = ELF.to_vec();
    wrong_machine[18] = 0x3e;
    for bad in [b"".as_slice(), &ELF[..18], wrong_machine.as_slice()] {
        fs::write(&input, bad).unwrap();
        check(invoke(&input), "Provide a static ARM64 BusyBox binary.");
    }
    fs::OpenOptions::new()
        .write(true)
        .open(&input)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    check(invoke(&input), "BusyBox exceeds 16 MiB.");
}
