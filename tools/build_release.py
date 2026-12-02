#!/usr/bin/env python3
"""Build a reproducible candidate add-on context from the audited component source."""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")

def build(component: Path, output: Path, key_file: Path, policy_pin: Path | None = None, catalog_output: Path | None = None):
    source = component.resolve(strict=True)
    files = {}
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source).as_posix()
        if path.is_symlink():
            raise ValueError("source_link_forbidden")
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        if relative == "care_policy_public_key.txt":
            continue
        if re.fullmatch(r"[a-zA-Z0-9_@./-]+", relative) is None:
            raise ValueError("source_path_invalid")
        files[relative] = path.read_bytes()
    if "__init__.py" not in files or "manifest.json" not in files or len(files) > 256:
        raise ValueError("source_incomplete")
    version = json.loads(files["manifest.json"])["version"]
    if re.fullmatch(r"\d+\.\d+\.\d+", version) is None:
        raise ValueError("release_version_invalid")
    if policy_pin is not None:
        pin = policy_pin.read_text("ascii").strip()
        public = base64.b64decode(pin + "=" * (-len(pin) % 4), altchars=b"-_", validate=True)
        if len(public) != 32:
            raise ValueError("policy_pin_invalid")
        files["care_policy_public_key.txt"] = (pin + "\n").encode()
    secret = key_file.read_text("ascii").strip()
    key_bytes = base64.b64decode(secret + "=" * (-len(secret) % 4), altchars=b"-_", validate=True)
    if len(key_bytes) not in (32, 64):
        raise ValueError("release_key_invalid")
    key = Ed25519PrivateKey.from_private_bytes(key_bytes[:32])
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if len(key_bytes) == 64 and key_bytes[32:] != public:
        raise ValueError("release_key_invalid")
    payload = {"schema": "iconic-home-release/1", "version": version,
               "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}}
    envelope = {"payload": payload, "key_id": hashlib.sha256(public).hexdigest(),
                "signature": b64(key.sign(b"helpdraft.iconic-home.release/1\n" + canonical(payload)))}
    archive = io.BytesIO()
    with gzip.GzipFile(fileobj=archive, mode="wb", filename="", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as tar:
            for name, data in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mtime = 0
                item.mode = 0o644
                item.uid = item.gid = 0
                item.uname = item.gname = ""
                tar.addfile(item, io.BytesIO(data))
    output.mkdir(parents=True, exist_ok=True)
    for shared in ("delegation_policy.py", "software_maintenance.py", "registry_policy.py", "maintenance_snapshot.py"):
        (output / shared).write_bytes(files[shared])
    (output / "integration.tar.gz").write_bytes(archive.getvalue())
    (output / "release-manifest.json").write_bytes(canonical(envelope) + b"\n")
    (output / "release-public-key.txt").write_text(b64(public) + "\n")
    if catalog_output is not None:
        if policy_pin is not None:
            raise ValueError("dev_policy_pin_is_not_a_release_catalog")
        catalog_output.mkdir(parents=True, exist_ok=True)
        (catalog_output / "care-release-manifest.json").write_bytes(canonical(envelope) + b"\n")
        (catalog_output / "care-release-public-key.txt").write_text(b64(public) + "\n")
    print(json.dumps({"version": version, "files": len(files), "key_id": envelope["key_id"],
                      "archive_sha256": hashlib.sha256(archive.getvalue()).hexdigest()}))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--component", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--policy-pin", type=Path)
    parser.add_argument("--catalog-output", type=Path)
    args = parser.parse_args()
    build(args.component, args.output, args.key_file, args.policy_pin, args.catalog_output)
