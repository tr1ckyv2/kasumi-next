// SPDX-License-Identifier: Apache-2.0
use std::{fs, path::PathBuf, process::Command};

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn schema_two_binds_exact_metadata_bytes_and_rejects_mismatched_inputs() {
    let fixture = Fixture(
        std::env::temp_dir().join(format!("kasumi-manifest-metadata-{}", std::process::id())),
    );
    fs::create_dir(&fixture.0).unwrap();
    let package = fixture.0.join("PRIVATE-input");
    let targets = fixture.0.join("PRIVATE-targets");
    let record = fixture.0.join("PRIVATE-record");
    let sha = "1".repeat(40);
    let checksum = "2".repeat(64);
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let revisions = format!(
        "{{{}}}",
        [
            "android12-5.10",
            "android13-5.10",
            "android13-5.15",
            "android14-5.15",
            "android14-6.1",
            "android15-6.6",
            "android16-6.12",
            "android17-6.18"
        ]
        .iter()
        .map(|target| format!(r#""{target}":"{sha}""#))
        .collect::<Vec<_>>()
        .join(",")
    );
    let metadata = format!(
        r#"{{"schema":1,"kind":"kasumi-offline-build-record","package_sha256":"{digest}","source_commit":"{sha}","kernel_revisions":{revisions},"toolchain_sha256":"{checksum}","inputs_sha256":"{checksum}"}}"#
    );
    fs::write(&package, b"abc").unwrap();
    fs::write(&targets, &revisions).unwrap();
    let execute = || {
        Command::new(env!("CARGO_BIN_EXE_kasumi-release-manifest-create"))
            .env_clear()
            .env("PATH", &fixture.0)
            .arg(&package)
            .args(["--source-commit", &sha, "--kernel-revisions"])
            .arg(&targets)
            .arg("--build-record")
            .arg(&record)
            .output()
            .unwrap()
    };

    for raw in [metadata.clone(), format!("{metadata}\n")] {
        fs::write(&record, &raw).unwrap();
        let out = execute();
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        let expected_hash = kasumi_mount_preview::raw_digest(raw.as_bytes());
        let expected = format!(
            "{{\"build_record_sha256\":\"{expected_hash}\",\"kernel_revisions\":{revisions},\"kind\":\"kasumi-release-provenance\",\"package_sha256\":\"{digest}\",\"schema\":2,\"source_commit\":\"{sha}\"}}\n"
        );
        assert_eq!(out.stdout, expected.as_bytes());
    }

    for bad in [
        metadata.replace(digest, &"3".repeat(64)),
        metadata.replace(
            &format!("\"source_commit\":\"{sha}\""),
            &format!("\"source_commit\":\"{}\"", "3".repeat(40)),
        ),
        metadata.replace(&revisions, &revisions.replace(&sha, &"3".repeat(40))),
    ] {
        fs::write(&record, bad).unwrap();
        let out = execute();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"Invalid manifest metadata or package.\n");
    }
}
