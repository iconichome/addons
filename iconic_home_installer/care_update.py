"""Verified component upgrade with retained rollback and explicit local update policy."""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
import re
import tarfile
import time
from pathlib import Path
from typing import Callable
from care_runtime import atomic, canonical, decode

UPDATE_LOCK = Path("/data/software_maintenance.lock")


class DispatchUnknown(Exception):
    """A physical dispatch may have occurred. Reconcile readback without another restart."""


def version(value: str) -> tuple[int, int, int]:
    if not isinstance(value, str) or re.fullmatch(r"\d+\.\d+\.\d+", value) is None:
        raise ValueError("invalid_version")
    return tuple(int(part) for part in value.split("."))


def should_install(current: str | None, target: str, auto_update: bool) -> bool:
    wanted = version(target)
    if current is None:
        return True
    installed = version(current)
    return bool(auto_update and installed < wanted)


def verify_release(stage: Path, manifest: dict, public_key: str, target: str) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    payload = manifest.get("payload")
    if not isinstance(payload, dict) or payload.get("schema") != "iconic-home-release/1" or payload.get("version") != target:
        raise ValueError("release_manifest_invalid")
    public = decode(public_key)
    if manifest.get("key_id") != hashlib.sha256(public).hexdigest():
        raise ValueError("release_issuer_mismatch")
    Ed25519PublicKey.from_public_bytes(public).verify(decode(manifest["signature"]),
        b"helpdraft.iconic-home.release/1\n" + canonical(payload))
    files = payload.get("files")
    if not isinstance(files, dict) or not files or len(files) > 256 or "__init__.py" not in files:
        raise ValueError("release_files_invalid")
    actual = set()
    for path in stage.rglob("*"):
        if path.is_symlink():
            raise ValueError("release_link_forbidden")
        if path.is_file():
            actual.add(path.relative_to(stage).as_posix())
    if actual != set(files):
        raise ValueError("release_file_set_mismatch")
    for relative, expected in files.items():
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts or re.fullmatch(r"[a-zA-Z0-9_@./-]+", relative) is None:
            raise ValueError("release_path_invalid")
        if hashlib.sha256((stage / relative).read_bytes()).hexdigest() != expected:
            raise ValueError("release_integrity_failed")
    if json.loads((stage / "manifest.json").read_text())["version"] != target:
        raise ValueError("release_version_mismatch")


def extract_bundle(archive: Path, stage: Path) -> None:
    if stage.exists() and any(stage.iterdir()):
        raise ValueError("release_stage_not_empty")
    stage.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        names = [m.name for m in members]
        if len(members) > 256 or len(names) != len(set(names)) or sum(m.size for m in members) > 16000000:
            raise ValueError("release_archive_invalid")
        for member in members:
            relative = Path(member.name)
            if (not member.isfile() or relative.is_absolute() or ".." in relative.parts
                    or re.fullmatch(r"[a-zA-Z0-9_@./-]+", member.name) is None or member.size > 2000000):
                raise ValueError("release_archive_invalid")
        for member in members:
            path = stage / member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = tar.extractfile(member)
            if data is None:
                raise ValueError("release_archive_invalid")
            path.write_bytes(data.read())


def maintenance_allowed(current: str | None, window: Callable[[], bool] | None) -> bool:
    if current is None:
        return False  # First installation only stages files; it never grants an HA restart.
    if window is None:
        return False
    try:
        return window() is True
    except Exception:
        return False


def reconcile(destination: Path, health: Callable[[], bool], restart: Callable[[], bool],
              allow_resume: bool = True, maintenance_window: Callable[[], bool] | None = None) -> str | None:
    """Finish only an owner-window update; startup has no restart authority."""
    from care_bootstrap import blocked
    if blocked(destination):
        return "recovery_paused"
    receipt = destination.parent / ".iconic_home_update.json"
    backup = destination.with_name(destination.name + ".rollback")
    if not receipt.exists():
        return None
    status = json.loads(receipt.read_text())
    if status.get("from") is None:
        return "recovery_paused"  # Legacy first-install receipts cannot authorize a restart.
    if status.get("state") not in {"staged", "checking"}:
        return None
    if status.get("from") is not None and not allow_resume:
        return "recovery_paused"  # A newer local opt-out also stops a previously interrupted automatic update.
    if not maintenance_allowed(status.get("from"), maintenance_window):
        return "recovery_paused"
    if destination.exists():
        installed = json.loads((destination / "manifest.json").read_text())["version"]
        if installed != status.get("to"):
            if installed == status.get("from") and not backup.exists():
                result = "unchanged" if status["state"] == "staged" else "rolled_back"
                atomic(receipt, {**status, "state": result, "at": int(time.time())})
                return result
            raise ValueError("update_reconciliation_conflict")
        try:
            if maintenance_allowed(status.get("from"), maintenance_window) and restart() and health():
                atomic(receipt, {**status, "state": "verified", "verified_at": int(time.time()),
                                 "rollback_retained": backup.exists()})
                return "verified"
        except Exception:
            pass
    if backup.exists():
        if destination.exists():
            failed = destination.with_name(destination.name + ".failed-" + str(time.time_ns()))
            os.replace(destination, failed)
        os.replace(backup, destination)
        try:
            restored = maintenance_allowed(status.get("from"), maintenance_window) and restart() and health()
        except Exception:
            restored = False
        result = "rolled_back" if restored else "rollback_unconfirmed"
        atomic(receipt, {**status, "state": result, "at": int(time.time())})
        return result
    atomic(receipt, {**status, "state": "failed", "at": int(time.time())})
    return "failed"


def install(stage: Path, destination: Path, target: str, manifest: dict, public_key: str,
            auto_update: bool, health: Callable[[], bool], restart: Callable[[], bool],
            maintenance_window: Callable[[], bool] | None = None) -> str:
    from care_bootstrap import blocked
    if blocked(destination):
        return "deferred_maintenance"
    current = None
    if destination.exists():
        current = json.loads((destination / "manifest.json").read_text())["version"]
    if current is None:
        return "manual_installation_required"
    if not should_install(current, target, auto_update):
        return "unchanged"
    if not maintenance_allowed(current, maintenance_window):
        return "deferred_maintenance"
    prior_receipt = destination.parent / ".iconic_home_update.json"
    if prior_receipt.exists():
        previous = json.loads(prior_receipt.read_text())
        if previous.get("to") == target and previous.get("state") in {"failed", "rolled_back", "rollback_unconfirmed"}:
            return "blocked"
    verify_release(stage, manifest, public_key, target)
    backup = destination.with_name(destination.name + ".rollback")
    receipt = destination.parent / ".iconic_home_update.json"
    if backup.exists():
        previous = json.loads(receipt.read_text()) if receipt.exists() else {}
        if previous.get("state") != "verified":
            raise ValueError("previous_update_requires_reconciliation")
        # Retain the prior recovery artifact as evidence, and free the one active rollback slot.
        os.replace(backup, backup.with_name(backup.name + "-" + str(time.time_ns())))
    atomic(receipt, {"state": "staged", "from": current, "to": target, "started_at": int(time.time())})
    if destination.exists():
        os.replace(destination, backup)
    try:
        os.replace(stage, destination)
    except OSError:
        if backup.exists() and not destination.exists():
            os.replace(backup, destination)
        atomic(receipt, {"state": "swap_failed", "from": current, "to": target, "at": int(time.time())})
        raise
    if not maintenance_allowed(current, maintenance_window):
        deferred = destination.with_name(destination.name + ".deferred-" + str(time.time_ns()))
        os.replace(destination, deferred)
        if backup.exists():
            os.replace(backup, destination)
        atomic(receipt, {"state": "deferred", "from": current, "to": target, "at": int(time.time())})
        return "deferred_maintenance"
    atomic(receipt, {"state": "checking", "from": current, "to": target, "started_at": int(time.time())})
    try:
        healthy = maintenance_allowed(current, maintenance_window) and restart() and health()
    except DispatchUnknown:
        atomic(receipt, {"state": "checking_unknown", "from": current, "to": target,
                         "at": int(time.time()), "rollback_retained": backup.exists()})
        return "unknown"
    except Exception:
        healthy = False
    if healthy:
        atomic(receipt, {"state": "verified", "from": current, "to": target,
                         "verified_at": int(time.time()), "rollback_retained": backup.exists()})
        return "verified"
    failed = destination.with_name(destination.name + ".failed-" + str(int(time.time())))
    os.replace(destination, failed)
    if backup.exists():
        os.replace(backup, destination)
        try:
            restored = maintenance_allowed(current, maintenance_window) and restart() and health()
        except Exception:
            restored = False
        atomic(receipt, {"state": "rolled_back" if restored else "rollback_unconfirmed",
                         "from": current, "to": target, "at": int(time.time()), "failed_artifact": failed.name})
        return "rolled_back" if restored else "rollback_unconfirmed"
    atomic(receipt, {"state": "failed", "to": target, "at": int(time.time())})
    return "failed"


def main() -> int:
    """Compatibility diagnostics only. Startup cannot dispatch a restart."""
    parser = argparse.ArgumentParser(description="Updates require the native maintenance worker. Initial files use care_bootstrap.")
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--recover", action="store_true")
    args = parser.parse_args()
    version(args.target)
    from care_bootstrap import blocked
    if blocked(args.destination):
        print("[Iconic Home] Prepared files await manual activation or review; startup performs no recovery writes.", flush=True)
        return 3
    print("[Iconic Home] File installation uses the explicit one-time action. Later updates require a native maintenance window.", flush=True)
    return 3


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError):
        print("[Iconic Home] Update requires a verified release; current installation preserved.", flush=True)
        raise SystemExit(2)
