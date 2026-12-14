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
        self.assertEqual(output["runtime_load"], "unmeasured")
        self.manifest.write_bytes(self.manifest.read_bytes().replace(b"b" * 40, b"c" * 40))
        self.cli(*options, code=2)
