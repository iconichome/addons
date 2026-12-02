"""One original native arm may recover one exact component; never a general restart.

The existing Care poll drives this state machine. A reply is reconciled after
current signed window revocation, with no second worker or permission renewal.
Configuration backup covers only the two editor files. This release performs no
configuration migration, so recovery verifies them and never overwrites YAML.
"""
from __future__ import annotations
import copy
import fcntl
import json
import os
import time
import uuid
from pathlib import Path
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import maintenance_snapshot as snapshot
import software_maintenance as policy
from care_runtime import decode, pinned_policy_key
from care_update import UPDATE_LOCK

NATIVE_JOURNAL = "software_maintenance_journal_v1"
IMMUTABLE = ("schema", "grant", "grant_sha256", "binding", "before", "candidate", "configuration", "capabilities", "before_boot_id", "ticket")
STARTUP_SECONDS = 180
PENDING = {"prepared", "stage_intent", "staged", "install_dispatch_intent", "awaiting_candidate",
           "restore_intent", "restored", "rollback_dispatch_intent", "awaiting_rollback"}


def latest(agent, cfg: Path, entry: dict, state: dict) -> tuple[dict, dict]:
    entries = [e for e in agent.read_stored_entries(cfg).values()
               if e.get("domain") == "iconic_home" and e.get("disabled_by") is None]
    if (len(entries) != 1 or entries[0].get("entry_id") != entry.get("entry_id")
            or (entries[0].get("options") or {}).get("writes_enabled") is not True):
        raise ValueError("maintenance_binding")
    key = (entries[0].get("data") or {}).get("store_key")
    if not isinstance(key, str) or not key or "/" in key or ".." in key:
        raise ValueError("maintenance_binding")
    current = json.loads(snapshot.read_file(cfg / ".storage" / key, snapshot.MAX_TREE))["data"]
    if current.get("pairing_state") != "active" or not policy.bound(current, state):
        raise ValueError("maintenance_binding")
    binding = {"entry_id": entries[0]["entry_id"], "store_key": key, **{k: current[k] for k in policy.BINDING}}
    return current, binding


def paths(cfg: Path, authority: dict) -> tuple[Path, Path, Path, Path]:
    grant_id = authority["grant"]["payload"]["grant_id"]
    if str(uuid.UUID(grant_id)) != grant_id:
        raise ValueError("maintenance_identity")
    base = cfg / "custom_components" / (".iconic-home-recovery-" + grant_id)
    return cfg / "custom_components/iconic_home", base / "component", base / "candidate", base / "configuration"


def admitted(agent, cfg, entry, state, journal, record, *, effect: bool, armed=True):
    current, binding = latest(agent, cfg, entry, state)
    options = agent.load_options()
    public = pinned_policy_key(options, current)
    authority = record.get("recovery")
    if not isinstance(authority, dict) or authority.get("binding") != binding:
        raise ValueError("maintenance_recovery_binding")
    envelope = authority["grant"]
    if effect:
        if options.get("auto_update") is not True:
            raise ValueError("maintenance_local_optout")
        grant = policy.verify_recovery(envelope, current, decode(public) if public else None,
                                       journal.cache(current), time.time())
    else:
        grant = policy.recovery_identity(envelope, current, decode(public) if public else None)
    native = current.get(NATIVE_JOURNAL, {}).get(grant["window_id"], {})
    evidence = native.get("recovery")
    if (not isinstance(evidence, dict) or any(evidence.get(k) != authority.get(k) for k in IMMUTABLE)
            or authority.get("grant_sha256") != snapshot.digest(envelope)
            or authority.get("before", {}).get("version") != grant["from_version"]
            or authority.get("candidate", {}).get("version") != grant["version"]
            or record.get("window_id") != grant["window_id"] or record.get("revision") != grant["revision"]
            or record.get("release_id") != grant["release_id"]):
        raise ValueError("maintenance_native_arm_missing")
    if armed:
        if (evidence.get("state") not in ({"armed"} if effect else {"armed", "verified", "rolled_back"})
                or native.get("phases", {}).get("install", {}).get("state") not in {"dispatched", "unknown"}
                or effect and evidence.get("restart_revoked") is not False):
            raise ValueError("maintenance_native_arm_missing")
    elif evidence.get("state") != "prepared":
        raise ValueError("maintenance_native_prepare_missing")
    now = time.time()
    if effect and (now < record.get("last_effect_check", 0) - 2 or now < grant["issued_at"] - 2):
        raise ValueError("maintenance_clock_changed")
    return current, authority, grant


def _save(journal, record, **values):
    record.update(values, at=int(time.time()))
    journal.save()


def start(agent, token, cfg, entry, state, journal, record, envelope, stage, release, public):
    """Called under the updater's existing host lock. Initial restart stays native."""
    from care_maintenance import native
    prepared = native(agent, token, state, "prepare", permit=envelope, phase="install",
                      candidate={"release": release, "public_key": public})
    recovery = prepared.get("recovery")
    if (not isinstance(recovery, dict) or prepared.get("window_id") != record["window_id"]
            or prepared.get("phase") != "install" or prepared.get("expires_at", 0) <= time.time()
            or recovery.get("ticket") != prepared.get("ticket")):
        raise ValueError("maintenance_prepare_unconfirmed")
    _save(journal, record, recovery=copy.deepcopy(recovery), recovery_phase="prepared")
    _, authority, _ = admitted(agent, cfg, entry, state, journal, record, effect=True, armed=False)
    destination, before, failed, config_backup = paths(cfg, authority)
    if before.exists() or failed.exists() or snapshot.component(destination) != authority["before"]:
        raise ValueError("maintenance_before_conflict")
    snapshot.backup_configuration(cfg, config_backup, authority["configuration"])
    from care_bootstrap import _durable_tree
    _durable_tree(stage)  # Candidate modes and bytes are durable before the native arm.
    snapshot.durable_tree(destination)
    if (snapshot.component(stage) != authority["candidate"] or snapshot.component(destination) != authority["before"]
            or snapshot.configuration(cfg) != authority["configuration"]):
        raise ValueError("maintenance_stage_conflict")
    admitted(agent, cfg, entry, state, journal, record, effect=True, armed=False)
    if prepared["expires_at"] <= time.time():
        raise ValueError("maintenance_prepare_expired")
    _save(journal, record, recovery_phase="stage_intent", last_effect_check=int(time.time()))
    os.replace(destination, before)
    snapshot.fsync_dir(before.parent)
    snapshot.fsync_dir(destination.parent)
    os.replace(stage, destination)
    snapshot.fsync_dir(destination.parent)
    if (snapshot.component(destination) != authority["candidate"] or snapshot.component(before) != authority["before"]
            or snapshot.configuration(cfg) != authority["configuration"]):
        raise ValueError("maintenance_stage_conflict")
    _save(journal, record, recovery_phase="staged")
    admitted(agent, cfg, entry, state, journal, record, effect=True, armed=False)
    # The native arm is written by the old runtime before its own restart call.
    _save(journal, record, recovery_phase="install_dispatch_intent", dispatched=True,
          dispatch_at=int(time.time()), status="running", last_effect_check=int(time.time()))
    try:
        response = native(agent, token, state, "restart", permit=envelope, phase="install", ticket=prepared["ticket"])
        accepted = response.get("state") == "dispatched" and response.get("window_id") == record["window_id"]
    except Exception:
        accepted = False
    _save(journal, record, recovery_phase="awaiting_candidate", status="running" if accepted else "unknown")


def _layout(destination: Path, before: Path, failed: Path, authority: dict) -> str:
    def read(path):
        return snapshot.component(path) if path.exists() else None
    a, b, c = read(destination), read(before), read(failed)
    if a == authority["candidate"] and b == authority["before"] and c is None:
        return "candidate"
    if a is None and b == authority["before"] and c == authority["candidate"]:
        return "between_renames"
    if a == authority["before"] and b is None and c == authority["candidate"]:
        return "restored"
    raise ValueError("maintenance_restore_conflict")


def _restore(agent, cfg, entry, state, journal, record):
    _, authority, _ = admitted(agent, cfg, entry, state, journal, record, effect=True)
    destination, before, failed, config_backup = paths(cfg, authority)
    snapshot.verify_configuration_backup(cfg, config_backup, authority["configuration"])
    layout = _layout(destination, before, failed, authority)
    if record.get("rollback_dispatched"):
        raise ValueError("maintenance_restart_already_consumed")
    if layout != "restored" and record.get("recovery_phase") != "restore_intent":
        _save(journal, record, recovery_phase="restore_intent", last_effect_check=int(time.time()))
    if layout == "candidate":
        admitted(agent, cfg, entry, state, journal, record, effect=True)
        snapshot.verify_configuration_backup(cfg, config_backup, authority["configuration"])
        if _layout(destination, before, failed, authority) != "candidate":
            raise ValueError("maintenance_restore_conflict")
        os.replace(destination, failed)
        snapshot.fsync_dir(destination.parent)
        snapshot.fsync_dir(failed.parent)
        layout = "between_renames"
    if layout == "between_renames":
        admitted(agent, cfg, entry, state, journal, record, effect=True)
        snapshot.verify_configuration_backup(cfg, config_backup, authority["configuration"])
        if _layout(destination, before, failed, authority) != "between_renames":
            raise ValueError("maintenance_restore_conflict")
        os.replace(before, destination)
        snapshot.fsync_dir(destination.parent)
        snapshot.fsync_dir(before.parent)
    if _layout(destination, before, failed, authority) != "restored":
        raise ValueError("maintenance_restore_conflict")
    _save(journal, record, recovery_phase="restored", last_effect_check=int(time.time()))


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _restart_restored_once(agent, token, cfg, entry, state, journal, record):
    """This sole Supervisor effect has no caller-provided URL, verb, target or body."""
    _, authority, _ = admitted(agent, cfg, entry, state, journal, record, effect=True)
    destination, before, failed, config_backup = paths(cfg, authority)
    snapshot.verify_configuration_backup(cfg, config_backup, authority["configuration"])
    if record.get("rollback_dispatched") or _layout(destination, before, failed, authority) != "restored":
        raise ValueError("maintenance_restart_already_consumed")
    dispatch = str(uuid.uuid4())
    _save(journal, record, recovery_phase="rollback_dispatch_intent", rollback_dispatched=True,
          rollback_dispatch_id=dispatch, rollback_dispatch_at=int(time.time()), last_effect_check=int(time.time()))
    # All gates run again after the durable intent. Any refusal burns this attempt, never retries it.
    admitted(agent, cfg, entry, state, journal, record, effect=True)
    snapshot.verify_configuration_backup(cfg, config_backup, authority["configuration"])
    if _layout(destination, before, failed, authority) != "restored":
        raise ValueError("maintenance_restore_conflict")
    request = Request("http://supervisor/core/restart", data=b"{}", method="POST",
                      headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with build_opener(ProxyHandler({}), _NoRedirect).open(request, timeout=15) as response:
            reply = json.load(response)
        accepted = isinstance(reply, dict) and reply.get("result") == "ok"
    except Exception:
        accepted = False
    _save(journal, record, recovery_phase="awaiting_rollback", status="running" if accepted else "unknown")


def _entry_failed(agent, token, entry) -> bool:
    code, entries = agent.api_call(token, "GET", "config/config_entries/entry")
    active = [e for e in entries if e.get("domain") == "iconic_home" and not e.get("disabled_by")] if isinstance(entries, list) else []
    return bool(code == 200 and len(active) == 1 and active[0].get("entry_id") == entry.get("entry_id")
                and active[0].get("state") == "setup_error")


def _advance(agent, token, cfg, entry, state, journal, record):
    from care_maintenance import native
    _, authority, grant = admitted(agent, cfg, entry, state, journal, record, effect=False)
    phase = "rollback" if record.get("rollback_dispatched") or record.get("recovery_phase") in {"restore_intent", "restored"} else "install"
    wanted = authority["candidate"] if phase == "install" else authority["before"]
    nonce = str(uuid.uuid4())
    try:
        observed = native(agent, token, state, "probe", grant=authority["grant"], phase=phase, nonce=nonce)
        if (observed.get("schema") != "home-software-maintenance-health/1" or observed.get("nonce") != nonce
                or observed.get("healthy") is not True or observed.get("version") != wanted["version"]
                or observed.get("entry_id") != authority["binding"]["entry_id"]
                or observed.get("component_sha256") != wanted["sha256"]
                or observed.get("configuration_sha256") != authority["configuration"]["sha256"]
                or not isinstance(observed.get("capabilities"), list)
                or not set(authority["capabilities"]).issubset(observed["capabilities"])
                or not isinstance(observed.get("boot_id"), str) or str(uuid.UUID(observed["boot_id"])) != observed["boot_id"]
                or observed["boot_id"] == authority["before_boot_id"]):
            raise ValueError("maintenance_probe_unconfirmed")
        admitted(agent, cfg, entry, state, journal, record, effect=False)
        if observed.get("complete") is True and type(observed.get("stable_seconds")) is int and observed["stable_seconds"] >= policy.HEALTH_SECONDS:
            nonce = str(uuid.uuid4())
            done = native(agent, token, state, "finish", grant=authority["grant"], phase=phase, nonce=nonce)
            status = "verified" if phase == "install" else "rolled_back"
            if (done.get("state") != status or done.get("nonce") != nonce or done.get("complete") is not True
                    or done.get("boot_id") != observed["boot_id"] or done.get("component_sha256") != wanted["sha256"]):
                raise ValueError("maintenance_finish_unconfirmed")
            _save(journal, record, recovery_phase=status, status=status, version_after=wanted["version"],
                  boot_id=done["boot_id"], health_seconds=done["stable_seconds"], health_samples=done["samples"])
        return  # A single healthy sample is deliberately not completion evidence.
    except Exception:
        pass
    if record.get("rollback_dispatched"):
        if time.time() > record.get("rollback_dispatch_at", 0) + STARTUP_SECONDS + policy.HEALTH_SECONDS:
            _save(journal, record, status="unknown", recovery_reason="recovery_health_unconfirmed")
        return  # The one consumed restart can only be observed, never sent again.
    if not record.get("dispatched"):
        return  # A prepared grant does not authorize recovery after a worker crash.
    elapsed = time.time() - record.get("dispatch_at", time.time())
    failed = False
    if elapsed >= 5:
        try:
            failed = _entry_failed(agent, token, entry)
        except Exception:
            pass
    if record.get("recovery_phase") in {"restore_intent", "restored"} or failed or elapsed >= STARTUP_SECONDS + policy.HEALTH_SECONDS:
        _restore(agent, cfg, entry, state, journal, record)
        _restart_restored_once(agent, token, cfg, entry, state, journal, record)


def advance(agent, token, cfg, entry, state, journal) -> bool:
    """Called only after the current authenticated Care reply and local closing-window write."""
    prefix = journal.binding(state) + "|"
    records = [r for key, r in journal.data["operations"].items()
               if key.startswith(prefix) and isinstance(r.get("recovery"), dict) and r.get("recovery_phase") in PENDING]
    if not records:
        return False
    if len(records) != 1:
        return True  # Ambiguous prior work blocks new effects instead of selecting a convenient record.
    UPDATE_LOCK.parent.mkdir(parents=True, exist_ok=True)
    with UPDATE_LOCK.open("a+") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        record = records[0]
        if record.get("recovery_phase") in {"install_dispatch_intent", "rollback_dispatch_intent"}:
            _save(journal, record, status="unknown")
        try:
            _advance(agent, token, cfg, entry, state, journal, record)
        except Exception:
            _save(journal, record, status="unknown", recovery_reason="recovery_requires_review")
    return record.get("recovery_phase") in PENDING
