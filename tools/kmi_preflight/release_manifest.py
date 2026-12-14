#!/usr/bin/env python3
"""Bind release metadata to a package, offline; optionally verify its signature."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from kmi_preflight import TARGETS

SCHEMA = 1
LIMIT = 16 * 1024
PACKAGE_LIMIT = 1024 * 1024 * 1024
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def regular(path):
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError("expected regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with_fd = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        with_fd.close()
        raise ValueError("expected regular file")
    return with_fd


def read_small(path, limit=LIMIT):
    with regular(path) as stream:
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError("input too large")
    return content


def package_hash(path):
    digest = hashlib.sha256()
    total = 0
    with regular(path) as stream:
        if os.fstat(stream.fileno()).st_size > PACKAGE_LIMIT:
            raise ValueError("package too large")
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            if total > PACKAGE_LIMIT:
                raise ValueError("package too large")
            digest.update(chunk)
    return digest.hexdigest()


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate(doc):
    keys = {"schema", "kind", "package_sha256", "source_commit", "kernel_revisions"}
    if not isinstance(doc, dict) or type(doc.get("schema")) is not int:
        raise ValueError("invalid manifest")
    schema = doc["schema"]
    if schema == 2:
        keys.add("build_record_sha256")
    if (schema not in {1, 2} or doc.keys() != keys
            or doc["kind"] != "kasumi-release-provenance"
            or not matches(doc["package_sha256"], DIGEST)
            or not matches(doc["source_commit"], COMMIT)
            or (schema == 2 and not matches(doc["build_record_sha256"], DIGEST))):
        raise ValueError("invalid manifest")
    targets = doc["kernel_revisions"]
    if (not isinstance(targets, dict) or targets.keys() != set(TARGETS)
            or any(not matches(commit, COMMIT) for commit in targets.values())):
        raise ValueError("expected exact supported KMI revision mapping")
    return doc


def build_record_digest(raw, manifest):
    """Match an operator-supplied record; never execute or fetch its inputs."""
    doc = parse(raw)
    fields = {"schema", "kind", "package_sha256", "source_commit", "kernel_revisions",
              "toolchain_sha256", "inputs_sha256"}
    if (not isinstance(doc, dict) or doc.keys() != fields
            or type(doc["schema"]) is not int or doc["schema"] != 1
            or doc["kind"] != "kasumi-offline-build-record"
            or any(doc[key] != manifest[key] for key in
                   ("package_sha256", "source_commit", "kernel_revisions"))
            or not all(matches(doc[key], DIGEST) for key in ("toolchain_sha256", "inputs_sha256"))):
        raise ValueError("build record does not match")
    return hashlib.sha256(raw).hexdigest()


def key_state(raw, key_id):
    doc = parse(raw)
    if (not isinstance(doc, dict) or doc.keys() != {"schema", "keys"}
            or type(doc["schema"]) is not int or doc["schema"] != 1):
        raise ValueError("invalid local trust policy")
    keys = doc["keys"]
    if (not isinstance(keys, dict) or not 1 <= len(keys) <= 64
            or any(not matches(key, DIGEST) or state not in ("active", "retired")
                   for key, state in keys.items())):
        raise ValueError("invalid local trust policy")
    return keys.get(key_id, "unknown")


def encode(doc):
    return (json.dumps(validate(doc), sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def openssl(args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=10)


def verify_signature(raw, key, signature):
    if len(signature) != 64:
        raise ValueError("invalid Ed25519 signature length")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        key_path, sig_path, payload = (root / name for name in ("key.pem", "sig", "manifest"))
        key_path.write_bytes(key)
        sig_path.write_bytes(signature)
        payload.write_bytes(raw)
        der = openssl(["pkey", "-pubin", "-in", str(key_path), "-pubout", "-outform", "DER"]).stdout
        if len(der) != len(ED25519_SPKI_PREFIX) + 32 or not der.startswith(ED25519_SPKI_PREFIX):
            raise ValueError("expected Ed25519 public key")
        openssl(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(key_path),
                 "-in", str(payload), "-sigfile", str(sig_path)])
        return hashlib.sha256(der).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("package")
    create.add_argument("--source-commit", required=True)
    create.add_argument("--kernel-revisions", required=True, help="JSON object with every target and its commit")
    create.add_argument("--build-record", help="bind a separately recorded build inventory")
    verify = commands.add_parser("verify")
    verify.add_argument("package")
    verify.add_argument("manifest")
    verify.add_argument("--public-key")
    verify.add_argument("--signature")
    verify.add_argument("--allow-unsigned", action="store_true", help="only verify package hash, not provenance")
    verify.add_argument("--trusted-build-record", help="check separately obtained build record bytes")
    verify.add_argument("--trust-policy", help="independently managed JSON of active and retired key IDs")
    args = parser.parse_args()
    try:
        if args.command == "create":
            doc = {"schema": SCHEMA, "kind": "kasumi-release-provenance",
                   "package_sha256": package_hash(args.package), "source_commit": args.source_commit,
                   "kernel_revisions": parse(read_small(args.kernel_revisions))}
            if args.build_record:
                doc["schema"] = 2
                doc["build_record_sha256"] = build_record_digest(read_small(args.build_record), doc)
            print(encode(doc).decode("ascii"), end="")
            return 0
        raw = read_small(args.manifest)
        doc = validate(parse(raw))
        if raw != encode(doc):
            raise ValueError("expected canonical manifest")
        key_id = None
        trust = "not_checked"
        if args.allow_unsigned:
            if args.public_key or args.signature or args.trust_policy or args.trusted_build_record:
                parser.error("--allow-unsigned cannot be combined with trust or signature options")
            verdict = "not_checked"
        else:
            if not args.public_key or not args.signature:
                parser.error("provide trusted --public-key and --signature, or explicitly pass --allow-unsigned")
            key_id = verify_signature(raw, read_small(args.public_key), read_small(args.signature, 64))
            trust = (key_state(read_small(args.trust_policy), key_id) if args.trust_policy
                     else "explicit_key")
            verdict = "verified"
        if package_hash(args.package) != doc["package_sha256"]:
            raise ValueError("package hash mismatch")
        build = "not_checked"
        if args.trusted_build_record:
            if "build_record_sha256" not in doc:
                build = "not_declared"
            else:
                try:
                    digest = build_record_digest(read_small(args.trusted_build_record), doc)
                except (OSError, ValueError, RecursionError):
                    build = "unmatched"
                else:
                    build = "matched" if digest == doc["build_record_sha256"] else "unmatched"
        trust_ok = trust in {"active", "explicit_key"}
        result = {"package_sha256_check": "passed", "signature": verdict,
                  "build_claims_independently_checked": False,
                  "runtime_load": "unmeasured"}
        if key_id is not None:
            result.update(signing_key_sha256=key_id, signing_key_trust=trust)
        if args.trusted_build_record:
            result["build_record_check"] = build
        print(json.dumps(result))
        return int((args.trust_policy is not None and not trust_ok) or
                   (args.trusted_build_record is not None and build != "matched"))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        parser.exit(2, "Invalid manifest, signature, package, or unavailable verifier.\n")


if __name__ == "__main__":
    raise SystemExit(main())
