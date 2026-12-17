// SPDX-License-Identifier: Apache-2.0
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const RUNNER: &str = env!("CARGO_BIN_EXE_kasumi-stock-smoke");
const RAW: &[u8] = b"synthetic stock input, never a kernel\n";
const GZIP: &[u8] = b"\x1f\x8bmock";
const ZSTD: &[u8] = b"\x28\xb5\x2f\xfdmock";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("kasumi-stock-test-{}-{nonce}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self(root);
        fs::create_dir(fixture.0.join("bin")).unwrap();
        let mut busy = vec![0; 70_018];
        busy[..6].copy_from_slice(b"\x7fELF\x02\x01");
        busy[18] = 0xb7;
        fs::write(fixture.0.join("busy"), busy).unwrap();
        fs::write(fixture.0.join("image"), RAW).unwrap();
        fixture.program("qemu", r#"#!/bin/sh
set -eu
for expected in -machine virt -accel tcg -cpu cortex-a72 -m 768 -smp 2 -nodefaults -display none -monitor none -serial stdio -no-reboot -nic none -kernel; do
    [ "$1" = "$expected" ] || exit 43
    shift
done
[ "$#" -eq 5 ] && [ "$2" = -initrd ] && [ -s "$3" ] &&
    [ "$4" = -append ] && [ "$5" = 'console=ttyAMA0 rdinit=/init panic=1' ] || exit 44
IFS= read -r image < "$1"
[ "$image" = 'synthetic stock input, never a kernel' ] || exit 45
printf '%s\n' called > "$MARKER"
printf '%s\n' 'KSN-SMOKE BEGIN'
case "$MODE" in
    timeout) while :; do :; done ;;
    signal) kill -TERM "$$" ;;
    fault) printf '%s\n' 'KASAN: synthetic serial fault' >&2 ;;
esac
printf '%s\n' 'KSN-SMOKE PASS fixture-read' 'KSN-SMOKE END'
"#);
        fixture
    }

    fn program(&self, name: &str, body: &str) {
        let path = self.0.join("bin").join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn run_with_log(&self, mode: &str, log: &Path) -> Output {
        Command::new(RUNNER)
            .env_clear()
            .env("PATH", self.path("bin"))
            .env("TMPDIR", &self.0)
            .env("MODE", mode)
            .env("MARKER", self.path("called"))
            .env("DECODER_TRACE", self.path("decoder"))
            .arg("--kernel")
            .arg(self.path("image"))
            .arg("--busybox")
            .arg(self.path("busy"))
            .arg("--log")
            .arg(log)
            .arg("--report")
            .arg(self.path("report"))
            .arg("--qemu")
            .arg(self.path("bin/qemu"))
            .args(["--timeout", "1"])
            .output()
            .unwrap()
    }

    fn run(&self, mode: &str) -> Output {
        self.run_with_log(mode, &self.path("serial"))
    }

    fn report(&self) -> String {
        fs::read_to_string(self.path("report")).unwrap()
    }

    fn assert_clean(&self) {
        assert!(!fs::read_dir(&self.0).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".ksn-stock-")
        }));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_field(report: &str, key: &str, value: &str) {
    assert!(
        report.contains(&format!(r#""{key}":"{value}""#))
            || report.contains(&format!(r#""{key}": "{value}""#)),
        "{key}={value} absent from {report}"
    );
}

#[test]
fn raw_gzip_and_zstd_dispatch_only_the_selected_mock_program() {
    let fixture = Fixture::new();
    for name in ["gzip", "zstd"] {
        fixture.program(name, &format!(
            "#!/bin/sh\n[ \"$1\" = -dc ] || exit 46\nprintf '%s\\n' '{name}' > \"$DECODER_TRACE\"\nprintf '%s\\n' 'synthetic stock input, never a kernel'\n"
        ));
    }
    for (input, expected) in [(RAW, None), (GZIP, Some("gzip\n")), (ZSTD, Some("zstd\n"))] {
        fs::write(fixture.path("image"), input).unwrap();
        let output = fixture.run("clean");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(fixture.path("called").is_file());
        assert_eq!(
            fs::read_to_string(fixture.path("decoder")).ok().as_deref(),
            expected
        );
        assert_field(&fixture.report(), "status", "passed");
        assert_field(&fixture.report(), "kasumi_runtime", "unmeasured");
        assert_eq!(fs::read(fixture.path("image")).unwrap(), input);
        fixture.assert_clean();
    }
}

#[test]
fn missing_and_failed_decompression_never_launch_mock_qemu() {
    for (input, decoder) in [(GZIP, "gzip"), (ZSTD, "zstd")] {
        let fixture = Fixture::new();
        fs::write(fixture.path("image"), input).unwrap();
        for (install, message) in [
            (false, "Cannot start the stock image decompressor."),
            (true, "Stock image decompression failed or timed out."),
        ] {
            if install {
                fixture.program(decoder, "#!/bin/sh\nexit 47\n");
            }
            let output = fixture.run("clean");
            assert_eq!(output.status.code(), Some(1));
            assert!(String::from_utf8(output.stderr).unwrap().contains(message));
            assert_field(&fixture.report(), "reason", "guest setup failed");
            assert!(!fixture.path("called").exists());
            assert_eq!(fs::read(fixture.path("image")).unwrap(), input);
            fixture.assert_clean();
        }
    }
}

#[test]
fn mock_timeout_signal_and_fault_keep_separate_reports() {
    let fixture = Fixture::new();
    for (mode, reason) in [
        ("fault", "kernel fault in serial output"),
        ("signal", "QEMU exited with status -15"),
        ("timeout", "QEMU timed out"),
    ] {
        let output = fixture.run(mode);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        let report = fixture.report();
        assert_field(&report, "reason", reason);
        assert_field(&report, "kasumi_runtime", "unmeasured");
        assert!(fs::read_to_string(fixture.path("serial"))
            .unwrap()
            .contains("KSN-SMOKE BEGIN"));
        fixture.assert_clean();
    }
}

#[test]
fn missing_qemu_and_output_alias_are_distinguished() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.path("bin/qemu")).unwrap();
    let setup = fixture.run("clean");
    assert_eq!(setup.status.code(), Some(1));
    assert!(String::from_utf8(setup.stderr)
        .unwrap()
        .contains("Cannot start the stock QEMU guest."));
    assert_field(&fixture.report(), "reason", "guest setup failed");
    let before = fs::read(fixture.path("report")).unwrap();
    let alias = fixture.run_with_log("clean", &fixture.path("image"));
    assert_eq!(alias.status.code(), Some(2));
    assert_eq!(fs::read(fixture.path("image")).unwrap(), RAW);
    assert_eq!(fs::read(fixture.path("report")).unwrap(), before);
    assert!(!fixture.path("called").exists());
    fixture.assert_clean();
}
