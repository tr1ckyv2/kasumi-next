import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from kmi_preflight import TARGETS


SCRIPT = Path(__file__).with_name("release_manifest.py")


class ReleaseManifestTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.package = self.root / "bundle.zip"
        self.package.write_bytes(b"synthetic package bytes")
        self.revisions = self.root / "revisions.json"
        self.revisions.write_text(json.dumps(dict.fromkeys(TARGETS, "a" * 40)))
        self.manifest = self.root / "manifest.json"
        self.manifest.write_bytes(self.cli("create", self.package, "--source-commit", "b" * 40,
                                           "--kernel-revisions", self.revisions).stdout)

    def cli(self, *args, code=0):
        run = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, timeout=15)
        self.assertEqual(run.returncode, code, run.stderr)
        return run

    def test_canonical_and_unsigned_opt_in(self):
        self.assertEqual(self.manifest.read_bytes(),
                         self.cli("create", self.package, "--source-commit", "b" * 40,
                                  "--kernel-revisions", self.revisions).stdout)
        self.cli("verify", self.package, self.manifest, code=2)
        output = self.cli("verify", self.package, self.manifest, "--allow-unsigned").stdout
        self.assertEqual(json.loads(output)["signature"], "not_checked")
        self.package.write_bytes(b"other")
        self.cli("verify", self.package, self.manifest, "--allow-unsigned", code=2)
        self.revisions.write_text('{"duplicate":1,"duplicate":2}')
        self.cli("create", self.package, "--source-commit", "b" * 40,
                 "--kernel-revisions", self.revisions, code=2)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for signature fixture")
    def test_ed25519_signature_and_tamper(self):
        key = self.root / "fixture.pem"
        public = self.root / "fixture.pub"
        sig = self.root / "fixture.sig"
        for args in (["genpkey", "-algorithm", "ED25519", "-out", key],
                     ["pkey", "-in", key, "-pubout", "-out", public],
                     ["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", self.manifest, "-out", sig]):
            subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=10)
        options = ("verify", self.package, self.manifest, "--public-key", public, "--signature", sig)
        output = json.loads(self.cli(*options).stdout)
        self.assertEqual(output["signature"], "verified")
        self.assertFalse(output["build_claims_independently_checked"])
        self.assertEqual(output["signing_key_trust"], "explicit_key")
        fingerprint = output["signing_key_sha256"]
        policy = self.root / "policy.json"
        for state, key_id, status in (("active", fingerprint, 0), ("retired", fingerprint, 1),
                                      ("unknown", "0" * 64, 1)):
            policy.write_text(json.dumps({"schema": 1, "keys": {
                key_id: "active" if state == "unknown" else state,
            }}))
            result = json.loads(self.cli(*options, "--trust-policy", policy, code=status).stdout)
            self.assertEqual(result["signature"], "verified")
            self.assertEqual(result["signing_key_trust"], state)
        self.assertEqual(output["runtime_load"], "unmeasured")
        self.manifest.write_bytes(self.manifest.read_bytes().replace(b"b" * 40, b"c" * 40))
        self.cli(*options, code=2)


    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for signature fixture")
    def test_manifest_v2_binds_build_record_without_claiming_actual_build(self):
        record_path = self.root / "observed-build.json"
        record = {
            "schema": 1, "kind": "kasumi-offline-build-record",
            "package_sha256": hashlib.sha256(self.package.read_bytes()).hexdigest(),
            "source_commit": "b" * 40, "kernel_revisions": dict.fromkeys(TARGETS, "a" * 40),
            "toolchain_sha256": "d" * 64, "inputs_sha256": "e" * 64,
        }
        record_path.write_text(json.dumps(record))
        cmd = ("create", self.package, "--source-commit", "b" * 40, "--kernel-revisions",
               self.revisions, "--build-record", record_path)
        raw = self.cli(*cmd).stdout
        self.manifest.write_bytes(raw)
        self.assertEqual(json.loads(raw)["schema"], 2)
        self.assertEqual(json.loads(raw)["build_record_sha256"],
                         hashlib.sha256(record_path.read_bytes()).hexdigest())

        key, public, sig = (self.root / name for name in ("fixture.pem", "fixture.pub", "fixture.sig"))
        for args in (["genpkey", "-algorithm", "ED25519", "-out", key],
                     ["pkey", "-in", key, "-pubout", "-out", public],
                     ["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", self.manifest, "-out", sig]):
            subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=10)
        verify = ("verify", self.package, self.manifest, "--public-key", public, "--signature", sig,
                  "--trusted-build-record", record_path)
        result = json.loads(self.cli(*verify).stdout)
        self.assertEqual(result["build_record_check"], "matched")
        self.assertFalse(result["build_claims_independently_checked"])
        record["toolchain_sha256"] = "f" * 64
        record_path.write_text(json.dumps(record))
        result = json.loads(self.cli(*verify, code=1).stdout)
        self.assertEqual((result["build_record_check"], result["signature"]), ("unmatched", "verified"))
        record["source_commit"] = "f" * 40
        record_path.write_text(json.dumps(record))
        self.cli(*cmd, code=2)
