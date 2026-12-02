"""Bounded component and editor-file snapshots. Never copies or restores .storage.

Shared by the native preflight and Care. The only supported configuration files
are the two native editor files. configuration.yaml is a dependency fingerprint,
not a restore target. No include is followed by this reader.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
import re
from pathlib import Path

SCOPE = "iconic-home-editor-files/1"
EDITOR_FILES = ("automations.yaml", "scenes.yaml")
MAX_FILE = 2_000_000
MAX_TREE = 16_000_000
HEX = re.compile(r"[a-f0-9]{64}\Z")
RELATIVE = re.compile(r"[A-Za-z0-9_@./-]+\Z")


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def blob_hash(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def read_file(path: Path, limit=MAX_FILE) -> bytes:
    if path.is_symlink() or not path.is_file() or path.resolve() != path or path.stat().st_size > limit:
        raise ValueError("maintenance_snapshot_path")
    with path.open("rb") as handle:
        before = os.fstat(handle.fileno())
        data = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
    if (len(data) > limit or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            or (path.stat().st_dev, path.stat().st_ino) != (before.st_dev, before.st_ino)):
        raise ValueError("maintenance_snapshot_changed")
    return data


def file_map(root: Path) -> dict[str, str]:
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise ValueError("maintenance_snapshot_path")
    files = {}
    total = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("maintenance_snapshot_link")
        relative = path.relative_to(root).as_posix()
        if "__pycache__" in path.relative_to(root).parts or path.suffix == ".pyc":
            continue  # Generated interpreter caches are not executable release authority.
        if path.is_file():
            if not RELATIVE.fullmatch(relative) or ".storage" in path.parts:
                raise ValueError("maintenance_snapshot_path")
            data = read_file(path)
            total += len(data)
            files[relative] = blob_hash(data)
            if len(files) > 256 or total > MAX_TREE:
                raise ValueError("maintenance_snapshot_size")
    if not files or "manifest.json" not in files or "__init__.py" not in files:
        raise ValueError("maintenance_snapshot_incomplete")
    return files


def component(root: Path) -> dict:
    files = file_map(root)
    manifest = json.loads(read_file(root / "manifest.json"))
    version = manifest.get("version")
    if not isinstance(version, str) or re.fullmatch(r"\d+\.\d+\.\d+", version) is None:
        raise ValueError("maintenance_snapshot_version")
    return {"version": version, "files": files, "sha256": digest(files)}


def configuration(cfg: Path) -> dict:
    files = {name: blob_hash(read_file(cfg / name)) for name in EDITOR_FILES}
    wiring = blob_hash(read_file(cfg / "configuration.yaml"))
    descriptor = {"schema": "home-software-configuration-snapshot/1", "scope": SCOPE,
                  "files": files, "include_sha256": wiring}
    return dict(descriptor, sha256=digest(descriptor))


def validate_configuration(value: dict) -> None:
    if (not isinstance(value, dict)
            or set(value) != {"schema", "scope", "files", "include_sha256", "sha256"}
            or value.get("schema") != "home-software-configuration-snapshot/1" or value.get("scope") != SCOPE
            or not isinstance(value.get("files"), dict) or set(value["files"]) != set(EDITOR_FILES)
            or any(not isinstance(v, str) or not HEX.fullmatch(v) for v in [*value["files"].values(), value.get("include_sha256"), value.get("sha256")])
            or digest({k: v for k, v in value.items() if k != "sha256"}) != value["sha256"]):
        raise ValueError("maintenance_configuration_descriptor")


def release(envelope: dict, public_text: str, permit: dict) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    def decode(text):
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "key_id", "signature"}:
        raise ValueError("maintenance_release_shape")
    public = decode(public_text)
    p = envelope["payload"]
    if (len(public) != 32 or envelope["key_id"] != blob_hash(public) or envelope["key_id"] != permit["release_key_id"]
            or not isinstance(p, dict) or p.get("schema") != "iconic-home-release/1"
            or p.get("version") != permit["version"] or digest(p) != permit["release_id"]
            or not isinstance(p.get("files"), dict) or not 1 <= len(p["files"]) <= 256
            or not {"__init__.py", "manifest.json"}.issubset(p["files"])):
        raise ValueError("maintenance_release_mismatch")
    for name, value in p["files"].items():
        if (not isinstance(name, str) or not RELATIVE.fullmatch(name) or Path(name).is_absolute()
                or ".." in Path(name).parts or "__pycache__" in Path(name).parts
                or not isinstance(value, str) or not HEX.fullmatch(value)):
            raise ValueError("maintenance_release_files")
    Ed25519PublicKey.from_public_bytes(public).verify(decode(envelope["signature"]),
        b"helpdraft.iconic-home.release/1\n" + canonical(p))
    return {"version": p["version"], "files": p["files"], "sha256": digest(p["files"])}


def fsync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def durable_tree(root: Path) -> None:
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("maintenance_snapshot_link")
        if path.is_file():
            with path.open("rb") as handle:
                os.fsync(handle.fileno())
    for path in sorted([root, *(p for p in root.rglob("*") if p.is_dir())], reverse=True):
        fsync_dir(path)


def backup_configuration(cfg: Path, destination: Path, expected: dict) -> None:
    validate_configuration(expected)
    if configuration(cfg) != expected or destination.exists():
        raise ValueError("maintenance_configuration_conflict")
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name in EDITOR_FILES:
        data = read_file(cfg / name)
        if blob_hash(data) != expected["files"][name]:
            raise ValueError("maintenance_configuration_conflict")
        fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
    fsync_dir(destination)
    fsync_dir(destination.parent)
    if configuration(cfg) != expected or any(blob_hash(read_file(destination / name)) != expected["files"][name] for name in EDITOR_FILES):
        raise ValueError("maintenance_configuration_conflict")


def verify_configuration_backup(cfg: Path, backup: Path, expected: dict) -> None:
    """No configuration migration is authorized in this profile: never overwrite YAML."""
    validate_configuration(expected)
    if (configuration(cfg) != expected
            or any(blob_hash(read_file(backup / name)) != expected["files"][name] for name in EDITOR_FILES)):
        raise ValueError("maintenance_configuration_conflict")
