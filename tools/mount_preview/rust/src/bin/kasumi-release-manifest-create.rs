// SPDX-License-Identifier: Apache-2.0
//! Offline canonical manifest creation. Does not open ZIP members, sign,
//! verify signatures, contact a network, or execute a package.
#![forbid(unsafe_code)]

use kasumi_mount_preview::raw_digest;
use kasumi_support_report::json::{self, Object, Value};
use sha2_const::Sha256;
use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};
const PACKAGE_LIMIT: u64 = 1024 * 1024 * 1024;
const METADATA_LIMIT: u64 = 16 * 1024;
const USAGE: &str = "Usage: kasumi-release-manifest-create PACKAGE --source-commit SHA --kernel-revisions JSON [--build-record JSON]";
const INVALID: &str = "Invalid manifest metadata or package.";
type Result<T> = std::result::Result<T, &'static str>;

fn regular(path: &Path) -> Result<File> {
    if !fs::metadata(path).map_err(|_| INVALID)?.is_file() {
        return Err(INVALID);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o4000); // O_NONBLOCK, including a raced FIFO replacement.
    }
    let file = options.open(path).map_err(|_| INVALID)?;
    if !file.metadata().map_err(|_| INVALID)?.is_file() {
        return Err(INVALID);
    }
    Ok(file)
}

fn small(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(path)?
        .take(METADATA_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    (bytes.len() as u64 <= METADATA_LIMIT)
        .then_some(bytes)
        .ok_or(INVALID)
}

fn package_digest(path: &Path) -> Result<String> {
    let file = regular(path)?;
    if file.metadata().map_err(|_| INVALID)?.len() > PACKAGE_LIMIT {
        return Err(INVALID);
    }
    let mut input = file.take(PACKAGE_LIMIT + 1);
    let mut bytes = vec![0; 1024 * 1024];
    let mut hash = Sha256::new();
    let mut total = 0;
    loop {
        let read = match input.read(&mut bytes) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(INVALID),
        };
        total += read as u64;
        if total > PACKAGE_LIMIT {
            return Err(INVALID);
        }
        hash = hash.update(&bytes[..read]);
    }
    let mut result = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(result, "{byte:02x}").unwrap();
    }
    Ok(result)
}

fn metadata(raw: &[u8]) -> Result<Value> {
    let (bytes, width, little) = if let Some(s) = raw.strip_prefix(b"\xff\xfe\0\0") {
        (s, 4, true)
    } else if let Some(s) = raw.strip_prefix(b"\0\0\xfe\xff") {
        (s, 4, false)
    } else if let Some(s) = raw.strip_prefix(b"\xff\xfe") {
        (s, 2, true)
    } else if let Some(s) = raw.strip_prefix(b"\xfe\xff") {
        (s, 2, false)
    } else if let Some(s) = raw.strip_prefix(b"\xef\xbb\xbf") {
        return json::parse(s).map_err(|_| INVALID);
    } else {
        match raw {
            [0, 0, ..] if raw.len() >= 4 => (raw, 4, false),
            [0, _, ..] => (raw, 2, false),
            [_, 0, 0, 0, ..] => (raw, 4, true),
            [_, 0, ..] => (raw, 2, true),
            _ => return json::parse(raw).map_err(|_| INVALID),
        }
    };
    if bytes.len() % width != 0 {
        return Err(INVALID);
    }
    let decoded = if width == 2 {
        let units: Vec<_> = bytes
            .chunks_exact(2)
            .map(|part| {
                let pair = [part[0], part[1]];
                if little {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                }
            })
            .collect();
        String::from_utf16(&units).map_err(|_| INVALID)?
    } else {
        let mut text = String::new();
        for part in bytes.chunks_exact(4) {
            let word = [part[0], part[1], part[2], part[3]];
            let scalar = if little {
                u32::from_le_bytes(word)
            } else {
                u32::from_be_bytes(word)
            };
            text.push(char::from_u32(scalar).ok_or(INVALID)?);
        }
        text
    };
    json::parse(decoded.as_bytes()).map_err(|_| INVALID)
}

fn lowercase_hex(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn text<'a>(obj: &'a Object, key: &str) -> Option<&'a str> {
    obj.get(key)?.string().ok()
}

fn revisions(value: &Value) -> Result<&Object> {
    let targets = json::parse(include_bytes!("../../../../kmi_preflight/kmi_targets.json"))
        .map_err(|_| INVALID)?;
    let names = targets
        .object()
        .ok()
        .and_then(|o| o.get("targets"))
        .and_then(|v| v.array().ok())
        .ok_or(INVALID)?;
    let revs = value.object().map_err(|_| INVALID)?;
    if revs.len() != names.len()
        || !names.iter().all(|n| {
            n.string()
                .ok()
                .and_then(|key| text(revs, key))
                .map_or(false, |sha| lowercase_hex(sha, 40))
        })
    {
        return Err(INVALID);
    }
    Ok(revs)
}

fn build_digest(raw: &[u8], package: &str, source: &str, revs: &Object) -> Result<String> {
    let value = metadata(raw)?;
    let record = value.object().map_err(|_| INVALID)?;
    if record.len() != 7
        || record.get("schema").and_then(|v| v.integer().ok()) != Some(1)
        || text(record, "kind") != Some("kasumi-offline-build-record")
        || text(record, "package_sha256") != Some(package)
        || text(record, "source_commit") != Some(source)
        || !["toolchain_sha256", "inputs_sha256"]
            .iter()
            .all(|key| text(record, key).map_or(false, |v| lowercase_hex(v, 64)))
    {
        return Err(INVALID);
    }
    let bound = revisions(record.get("kernel_revisions").ok_or(INVALID)?)?;
    if revs.keys().any(|key| text(revs, key) != text(bound, key)) {
        return Err(INVALID);
    }
    Ok(raw_digest(raw))
}

fn create(package: &Path, commit: &str, input: &Path, build: Option<&Path>) -> Result<String> {
    if !lowercase_hex(commit, 40) {
        return Err(INVALID);
    }
    let input = metadata(&small(input)?)?;
    let revs = revisions(&input)?;
    let digest = package_digest(package)?;
    let build = build
        .map(|path| build_digest(&small(path)?, &digest, commit, revs))
        .transpose()?;
    let mut json = String::from("{");
    if let Some(ref record) = build {
        write!(json, "\"build_record_sha256\":\"{record}\",").unwrap();
    }
    json.push_str("\"kernel_revisions\":{");
    for (index, key) in revs.keys().enumerate() {
        if index != 0 {
            json.push(',');
        }
        let sha = text(revs, key).ok_or(INVALID)?;
        write!(json, "\"{key}\":\"{sha}\"").unwrap();
    }
    let schema = if build.is_some() { 2 } else { 1 };
    writeln!(json, "}},\"kind\":\"kasumi-release-provenance\",\"package_sha256\":\"{digest}\",\"schema\":{schema},\"source_commit\":\"{commit}\"}}").unwrap();
    Ok(json)
}

fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let mut package = None;
    let mut commit = None;
    let mut revs = None;
    let mut build = None;
    while let Some(arg) = args.next() {
        let slot = match arg.to_str() {
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            Some("--source-commit") => &mut commit,
            Some("--kernel-revisions") => &mut revs,
            Some("--build-record") => &mut build,
            Some(value) if value.starts_with('-') => return Err(USAGE),
            _ if package.is_none() => {
                package = Some(arg);
                continue;
            }
            _ => return Err(USAGE),
        };
        *slot = Some(args.next().ok_or(USAGE)?);
    }
    let manifest = create(
        Path::new(&package.ok_or(USAGE)?),
        commit
            .as_ref()
            .and_then(|s: &OsString| s.to_str())
            .ok_or(USAGE)?,
        Path::new(&revs.ok_or(USAGE)?),
        build.as_ref().map(Path::new),
    )?;
    io::stdout()
        .lock()
        .write_all(manifest.as_bytes())
        .map_err(|_| INVALID)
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
    fn exact_sha256_and_canonical_target_order() {
        let root =
            std::env::temp_dir().join(format!("manifest-create-{}-fixture", std::process::id()));
        fs::create_dir(&root).unwrap();
        let package = root.join("package");
        let kernels = root.join("kernels");
        fs::write(&package, b"abc").unwrap();
        let targets =
            json::parse(include_bytes!("../../../../kmi_preflight/kmi_targets.json")).unwrap();
        let names = targets.object().unwrap()["targets"].array().unwrap();
        let sha = "1".repeat(40);
        let fields = names
            .iter()
            .rev()
            .map(|name| format!("\"{}\":\"{sha}\"", name.string().unwrap()))
            .collect::<Vec<_>>()
            .join(",");
        fs::write(&kernels, format!("{{{fields}}}")).unwrap();
        let manifest = create(&package, &sha, &kernels, None).unwrap();
        assert!(manifest.contains("\"package_sha256\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\""));
        assert!(manifest.starts_with("{\"kernel_revisions\":{\"android12-5.10\":"));
        assert!(manifest.ends_with(&format!("\"schema\":1,\"source_commit\":\"{sha}\"}}\n")));
        fs::write(&kernels, b"{\"duplicate\":1,\"duplicate\":2}").unwrap();
        assert!(create(&package, &sha, &kernels, None).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn metadata_text_encodings_keep_value_and_reject_partial_units() {
        let s = "{\"key\":\"A\"}";
        let le: Vec<_> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<_> = s.chars().flat_map(|c| u32::from(c).to_be_bytes()).collect();
        for raw in [s.as_bytes(), &le, &be] {
            let obj = metadata(raw).unwrap();
            assert_eq!(text(obj.object().unwrap(), "key"), Some("A"));
        }
        assert!(metadata(&le[..le.len() - 1]).is_err());
    }
}
