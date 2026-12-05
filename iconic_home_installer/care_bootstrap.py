"""One local, versioned file installation. This module has no restart/reload executor.

The add-on owner's exact bundled-version choice is consumed before any rename.
A crash is reconciled as unknown, never as permission to repeat the swap. Loaded
runtime verification is read-only and separate from the durable files receipt.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable

from care_runtime import atomic, canonical
from care_update import UPDATE_LOCK, extract_bundle, verify_release, version
from care_version import COMPONENT_VERSION

TARGET = COMPONENT_VERSION
READABLE_TARGETS = frozenset({"1.4.0", "1.5.0", "1.5.1", "1.5.2", TARGET})  # Historical receipt is read-only, never new staging authority.
LEGACY_BEFORE = (1, 3, 0)
SCHEMA = "iconic-home-file-bootstrap/1"
RECEIPT = ".iconic_home_bootstrap.json"
ARCHIVE = Path("/integration.tar.gz")
MANIFEST = Path("/release-manifest.json")
PUBLIC_KEY = Path("/release-public-key.txt")
LOCK = UPDATE_LOCK
OPTIONS = Path("/data/options.json")
STAGE_ACTION = "stage-" + TARGET
RESTORE_ACTION = "restore-before-" + TARGET
STATES = {"intent", "unknown", "conflict", "files_staged_awaiting_manual_restart",
          "activated", "restore_intent", "restore_unknown", "files_restored_awaiting_manual_restart"}


def _json(path: Path, limit: int = 1048576):
    if path.is_symlink() or path.stat().st_size > limit:
        raise ValueError("bootstrap_storage_invalid")
    return json.loads(path.read_text(encoding="utf-8"))


def options() -> dict:
    value = _json(OPTIONS) if OPTIONS.exists() else {}
    if not isinstance(value, dict):
        raise ValueError("bootstrap_options_invalid")
    return value


def receipt_path(destination: Path) -> Path:
    return destination.parent / RECEIPT


def record(destination: Path) -> dict | None:
    path = receipt_path(destination)
    if not path.exists():
        if path.is_symlink():
            raise ValueError("bootstrap_receipt_invalid")
        return None
    value = _json(path)
    if (not isinstance(value, dict) or value.get("schema") != SCHEMA
            or value.get("state") not in STATES or value.get("target") not in READABLE_TARGETS
            or not isinstance(value.get("files"), dict) or not value["files"]
            or len(value["files"]) > 256 or not isinstance(value.get("request_id"), str)
            or not isinstance(value.get("release_id"), str)):
        raise ValueError("bootstrap_receipt_invalid")
    return value


def blocked(destination: Path) -> bool:
    """Fail closed even if an interrupted swap left no destination directory."""
    try:
        row = record(destination)
        return row is not None and row["state"] != "activated"
    except (OSError, ValueError, KeyError, TypeError):
        return True


def pending_version(destination: Path) -> str:
    try:
        row = record(destination)
        return (row.get("from_version") or "0.0.0") if row else "0.0.0"
    except (OSError, ValueError, KeyError, TypeError):
        return "0.0.0"


def _files(root: Path) -> dict[str, str] | None:
    if root.is_symlink():
        raise ValueError("bootstrap_link_forbidden")
    if not root.exists():
        return None
    if not root.is_dir():
        raise ValueError("bootstrap_destination_invalid")
    result = {}
    total = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("bootstrap_link_forbidden")
        relative = path.relative_to(root)
        # Python creates these while the old runtime is still running. They are
        # retained in the backup but never provide source or loaded-version evidence.
        if "__pycache__" in relative.parts or path.suffix == ".pyc":
            continue
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("bootstrap_file_invalid")
        size = path.stat().st_size
        total += size
        if size > 4000000 or total > 64000000 or len(result) >= 1024:
            raise ValueError("bootstrap_source_too_large")
        result[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def _identity(root: Path):
    if not root.exists():
        return None
    value = root.stat()
    return {"device": value.st_dev, "inode": value.st_ino}


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _durable_tree(root: Path, normalize: bool = True) -> None:
    directories = [root]
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("bootstrap_link_forbidden")
        if path.is_dir():
            directories.append(path)
        elif path.is_file():
            # The signed release contains source files, not private connector state.
            if normalize:
                os.chmod(path, 0o644)
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
    for directory in sorted(directories, key=lambda p: len(p.parts), reverse=True):
        if normalize:
            os.chmod(directory, 0o755)
        _fsync_dir(directory)


def _binding(cfg: Path, existing: bool):
    path = cfg / ".storage/core.config_entries"
    doc = _json(path, 4000000) if path.exists() else {"data": {"entries": []}}
    entries = doc.get("data", {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("bootstrap_entries_invalid")
    active = [e for e in entries if isinstance(e, dict)
              and e.get("domain") == "iconic_home" and e.get("disabled_by") is None]
    if not existing:
        if active:
            raise ValueError("bootstrap_missing_component_with_existing_entry")
        return None
    if len(active) != 1:
        raise ValueError("bootstrap_single_installation_required")
    entry = active[0]
    key = (entry.get("data") or {}).get("store_key")
    if (not isinstance(key, str) or not key or "/" in key or ".." in key
            or not isinstance(entry.get("entry_id"), str)):
        raise ValueError("bootstrap_entry_binding_invalid")
    state = _json(cfg / ".storage" / key).get("data")
    if (not isinstance(state, dict) or not isinstance(state.get("installation_id"), str)
            or not state["installation_id"] or len(state["installation_id"]) > 128
            or type(state.get("generation")) is not int or state["generation"] < 1):
        raise ValueError("bootstrap_entry_binding_invalid")
    return {"entry_id": entry["entry_id"], "store_key": key,
            "installation_id": state["installation_id"], "generation": state["generation"]}


def _unsettled_update(destination: Path) -> bool:
    path = destination.parent / ".iconic_home_update.json"
    backup = destination.with_name(destination.name + ".rollback")
    if path.is_symlink() or backup.is_symlink():
        return True
    if not path.exists():
        return backup.exists()
    prior = _json(path)
    return (not isinstance(prior, dict)
            or prior.get("state") not in {"verified", "unchanged", "rolled_back", "deferred"}
            or (backup.exists() and prior.get("state") != "verified"))


def _backup(destination: Path) -> Path:
    return destination.parent / (".iconic_home_bootstrap_backup_" + TARGET.replace(".", "_"))


def _save(destination: Path, row: dict, state: str, **extra) -> dict:
    value = {**row, **extra, "state": state, "updated_at": int(time.time())}
    atomic(receipt_path(destination), value)
    return value


def _same_source(destination: Path, source, identity, cfg: Path, binding) -> bool:
    return (_files(destination) == source and _identity(destination) == identity
            and _binding(cfg, source is not None) == binding)


def _view(row: dict | None, state: str | None = None) -> dict:
    if row is None:
        return {"state": state or "unchanged", "restart_requested": False}
    return {"state": state or row["state"], "request_id": row["request_id"],
            "target": row["target"], "restart_requested": False}


def _restore(destination: Path, row: dict, read_options: Callable[[], dict]) -> dict:
    if row.get("target") != TARGET:
        return _view(row, "restore_unavailable")  # A new-version choice cannot restore a historical receipt.
    if row.get("restore_request_id") is not None:
        return _view(row)  # The exact restore choice is also consumed once.
    if row["state"] not in {"unknown", "files_staged_awaiting_manual_restart"} or row.get("source_files") is None:
        return _view(row, "restore_unavailable")
    backup = _backup(destination)
    retained = destination.parent / (".iconic_home_bootstrap_candidate_" + TARGET.replace(".", "_"))
    before = _files(destination)
    if (retained.exists() or retained.is_symlink() or _files(backup) != row["source_files"]
            or before not in (None, row["files"])
            or _binding(destination.parent.parent, True) != row["binding"]):
        return _view(row, "restore_conflict")
    restore_id = hashlib.sha256(canonical({"stage": row["request_id"], "action": RESTORE_ACTION})).hexdigest()
    row = _save(destination, row, "restore_intent", restore_request_id=restore_id)
    try:
        if (read_options().get("bootstrap_action", "none") != RESTORE_ACTION
                or _files(destination) != before or _files(backup) != row["source_files"]
                or _binding(destination.parent.parent, True) != row["binding"]):
            return _view(_save(destination, row, "conflict", code="restore_precondition_changed"))
        if destination.exists():
            os.replace(destination, retained)
            _fsync_dir(destination.parent)
        os.replace(backup, destination)
        _fsync_dir(destination.parent)
        if _files(destination) != row["source_files"]:
            raise ValueError("restore_readback_mismatch")
        return _view(_save(destination, row, "files_restored_awaiting_manual_restart"))
    except Exception:
        return _view(_save(destination, row, "restore_unknown", code="restore_interrupted"))


def stage_once(cfg: Path, read_options: Callable[[], dict] = options, *,
               archive: Path = ARCHIVE, manifest: Path = MANIFEST,
               public_key: Path = PUBLIC_KEY, lock_path: Path | None = None) -> dict:
    """Called by the existing add-on startup. Never contacts HA or executes code."""
    destination = cfg / "custom_components/iconic_home"
    chosen = read_options().get("bootstrap_action", "none")
    if chosen not in {"none", STAGE_ACTION, RESTORE_ACTION}:
        return _view(None, "explicit_version_required")
    # A default-off existing install is completely untouched, including no journal.
    if chosen == "none" and destination.exists() and not receipt_path(destination).exists():
        return _view(None)
    for path in (cfg, destination.parent, destination):
        if path.is_symlink():
            raise ValueError("bootstrap_link_forbidden")
    destination.parent.mkdir(parents=True, exist_ok=True)
    lock_path = lock_path or LOCK
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return _view(None, "maintenance_busy")
        row = record(destination)
        if row is not None:
            if row["state"] in {"intent", "restore_intent"}:
                row = _save(destination, row, "restore_unknown" if row["state"] == "restore_intent" else "unknown",
                            code="interrupted_after_intent")
            if chosen == RESTORE_ACTION:
                return _restore(destination, row, read_options)
            return _view(row)  # Never re-stage, even after file deletion or an add-on update.
        if chosen == RESTORE_ACTION:
            return _view(None, "restore_unavailable")
        if _unsettled_update(destination):
            return _view(None, "previous_update_requires_review")
        source = _files(destination)
        identity = _identity(destination)
        current = None
        if source is not None:
            if chosen != STAGE_ACTION:
                return _view(None)
            current = _json(destination / "manifest.json").get("version")
            if "__init__.py" not in source or version(current) >= LEGACY_BEFORE:
                return _view(None, "native_window_required")
        binding = _binding(cfg, source is not None)
        backup = _backup(destination)
        if backup.exists() or backup.is_symlink():
            return _view(None, "backup_requires_review")
        if shutil.disk_usage(destination.parent).free < 32000000:
            return _view(None, "insufficient_space")
        envelope = _json(manifest)
        public = public_key.read_text(encoding="utf-8").strip()
        with tempfile.TemporaryDirectory(prefix=".iconic-home-bootstrap-", dir=destination.parent) as temp:
            stage = Path(temp) / "iconic_home"
            extract_bundle(archive, stage)
            verify_release(stage, envelope, public, TARGET)
            _durable_tree(stage)
            if source is not None:
                _durable_tree(destination, normalize=False)
            release_id = hashlib.sha256(canonical(envelope["payload"])).hexdigest()
            action = STAGE_ACTION if source is not None else "initial-" + TARGET
            request_id = hashlib.sha256(canonical({"action": action, "release_id": release_id,
                "source": source, "binding": binding})).hexdigest()
            row = {"schema": SCHEMA, "request_id": request_id, "action": action, "target": TARGET,
                   "from_version": current, "release_id": release_id, "release_key_id": envelope["key_id"],
                   "files": envelope["payload"]["files"], "source_files": source, "source_identity": identity,
                   "binding": binding, "created_at": int(time.time())}
            # This fsync is the authority boundary: it precedes the first source rename.
            row = _save(destination, row, "intent")
            try:
                if (read_options().get("bootstrap_action", "none") != chosen
                        or not _same_source(destination, source, identity, cfg, binding)
                        or _files(stage) != row["files"] or backup.exists()):
                    return _view(_save(destination, row, "conflict", code="stage_precondition_changed"))
                if source is not None:
                    os.replace(destination, backup)
                    _fsync_dir(destination.parent)
                os.replace(stage, destination)
                _fsync_dir(destination.parent)
                if _files(destination) != row["files"] or (source is not None and _files(backup) != source):
                    raise ValueError("bootstrap_readback_mismatch")
                return _view(_save(destination, row, "files_staged_awaiting_manual_restart"))
            except Exception:
                # Do not retry a rename or restart HA to resolve uncertain completion.
                return _view(_save(destination, row, "unknown", code="stage_interrupted"))


def observe_loaded(agent, token: str, cfg: Path, entry: dict, state: dict) -> bool:
    """A read-only native status and loaded entry can settle manual activation."""
    destination = cfg / "custom_components/iconic_home"
    if not blocked(destination):
        return False
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with LOCK.open("a+") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        row = record(destination)
        if row is None or row["state"] not in {"unknown", "files_staged_awaiting_manual_restart"}:
            return False
        binding = _binding(cfg, True)
        original = row["binding"]
        if original is not None:
            if (any(binding[k] != original[k] for k in ("entry_id", "installation_id"))
                    or binding["generation"] < original["generation"]):
                return False
            if binding["store_key"] != original["store_key"]:
                # Native re-pairing replaces its store with one named for the new
                # generation. Accept only that exact rotation for the same home;
                # arbitrary store changes cannot settle the original receipt.
                expected_key = f"iconic_home.{binding['installation_id']}.{binding['generation']}"
                if (binding["generation"] <= original["generation"]
                        or binding["store_key"] != expected_key):
                    return False
        # Re-pairing can establish the policy pin after the owner has restarted HA.
        # This only records the loaded version; it never renews the consumed stage
        # choice. Stage and restore still require their original exact binding.
        if (binding["entry_id"] != entry.get("entry_id")
                or binding["installation_id"] != state.get("installation_id")
                or binding["generation"] != state.get("generation") or _files(destination) != row["files"]):
            return False
        code, reply = agent.api_call(token, "POST", "services/iconic_home/software_maintenance?return_response",
            {"operation": "status", "installation_id": state["installation_id"]})
        observed = reply.get("service_response") if isinstance(reply, dict) else None
        if (code not in (200, 201) or not isinstance(observed, dict) or observed.get("version") != row["target"]
                or observed.get("supported") is not True or type(observed.get("ready")) is not bool
                or not isinstance(observed.get("boot_id"), str)):
            return False
        try:
            if str(uuid.UUID(observed["boot_id"])) != observed["boot_id"]:
                return False
        except ValueError:
            return False
        code, entries = agent.api_call(token, "GET", "config/config_entries/entry")
        active = [e for e in entries if isinstance(e, dict) and e.get("domain") == "iconic_home"
                  and not e.get("disabled_by")] if isinstance(entries, list) else []
        if (code != 200 or len(active) != 1 or active[0].get("entry_id") != binding["entry_id"]
                or active[0].get("state") != "loaded" or _binding(cfg, True) != binding
                or _files(destination) != row["files"]):
            return False
        _save(destination, row, "activated", loaded_version=row["target"],
              loaded_boot_id=observed["boot_id"], activation_binding=binding)
        return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare only the signed bundled component; HA restart remains manual.")
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    result = stage_once(args.config)
    status = result["state"]
    if status == "files_staged_awaiting_manual_restart":
        print("[Iconic Home] Files ready for v" + result["target"] + ". Home Assistant has NOT been restarted. "
              "When convenient, restart Home Assistant manually from its normal controls.", flush=True)
    elif status == "files_restored_awaiting_manual_restart":
        print("[Iconic Home] Previous files restored. Running recovery is unconfirmed; "
              "restart Home Assistant manually when convenient.", flush=True)
    elif status == "activated":
        print("[Iconic Home] The prepared component was confirmed loaded. The one-time choice is already consumed.", flush=True)
    elif status != "unchanged":
        print("[Iconic Home] One-time installation: " + status +
              ". No restart requested; retained files need review before another action.", flush=True)
    return 0 if status in {"unchanged", "activated", "files_staged_awaiting_manual_restart",
                          "files_restored_awaiting_manual_restart"} else 3


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print("[Iconic Home] One-time installation could not be verified. No restart requested. "
              "Keep the previous files and inspect this installation before proceeding.", flush=True)
        raise SystemExit(2)
