"""Trigger: a legacy home has no native updater interlock; add-on starts or crashes.
Impact: silent version replacement/restart, repeated consent, loss of a working copy.
Boundary: real signed archives, durable receipts and file renames in private temp
directories; finite HA read-only spies. There is no network or physical HA call.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_bootstrap as bootstrap
import care_runtime
import care_update
import care_maintenance
from test_care_execution import release
from test_software_maintenance import fixture as maintenance_fixture, apply, run


def bind(cfg, generation=2, count=1):
    storage = cfg / ".storage"
    storage.mkdir(exist_ok=True)
    state = {"installation_id": "22222222-2222-4222-8222-222222222222", "generation": generation}
    entry = {"domain": "iconic_home", "entry_id": "entry-one", "disabled_by": None,
             "data": {"store_key": f"iconic_home.{state['installation_id']}.{generation}"}, "options": {"writes_enabled": False}}
    (storage / entry["data"]["store_key"]).write_text(json.dumps({"data": state}))
    entries = [entry]
    if count > 1:
        entries.append({**entry, "entry_id": "foreign-entry"})
    (storage / "core.config_entries").write_text(json.dumps({"data": {"entries": entries}}))
    return entry, state


def fixture(tmp_path, monkeypatch, existing=True):
    stage, manifest, pin = release(tmp_path, bootstrap.TARGET)
    archive = tmp_path / "bundled.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(stage.iterdir()):
            tar.add(path, arcname=path.name)
    manifest_path = tmp_path / "release-manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    pin_path = tmp_path / "release-public-key.txt"
    pin_path.write_text(pin)
    cfg = tmp_path / "config"
    cfg.mkdir()
    target = cfg / "custom_components/iconic_home"
    entry = state = None
    if existing:
        target.mkdir(parents=True)
        (target / "__init__.py").write_text("# original\n")
        (target / "manifest.json").write_text('{"version":"1.1.0"}')
        entry, state = bind(cfg)
    opts = {"auto_update": False, "bootstrap_action": "none"}
    lock = tmp_path / "shared-maintenance.lock"
    monkeypatch.setattr(bootstrap, "LOCK", lock)
    f = SimpleNamespace(cfg=cfg, target=target, archive=archive, manifest=manifest_path,
                        public_key=pin_path, options=opts, lock=lock, entry=entry, state=state)
    f.call = lambda: bootstrap.stage_once(cfg, lambda: opts, archive=archive, manifest=manifest_path,
                                         public_key=pin_path, lock_path=lock)
    return f


def test_existing_default_off_is_byte_unchanged_and_creates_no_receipt(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    before = bootstrap._files(f.target)
    assert f.call() == {"state": "unchanged", "restart_requested": False}
    assert bootstrap._files(f.target) == before
    assert not bootstrap.receipt_path(f.target).exists()
    assert not bootstrap._backup(f.target).exists()
    f.options["auto_update"] = True
    assert f.call()["state"] == "unchanged"  # Automatic update is not bootstrap approval.


def test_exact_stage_with_auto_update_false_is_durable_once_and_retains_source(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    before = bootstrap._files(f.target)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    original_replace = os.replace
    source_moves = []
    def replace(src, dst):
        if Path(src) == f.target or Path(dst) == f.target:
            persisted = bootstrap.record(f.target)
            assert persisted["state"] == "intent"
            assert persisted["source_files"] == before
            source_moves.append((Path(src), Path(dst)))
        return original_replace(src, dst)
    monkeypatch.setattr(os, "replace", replace)
    result = f.call()
    assert result["state"] == "files_staged_awaiting_manual_restart"
    assert result["restart_requested"] is False
    assert len(source_moves) == 2
    assert bootstrap._files(bootstrap._backup(f.target)) == before
    assert json.loads((f.target / "manifest.json").read_text())["version"] == "1.5.3"
    row = bootstrap.record(f.target)
    assert row["binding"]["generation"] == 2 and row["action"] == bootstrap.STAGE_ACTION
    assert f.options["auto_update"] is False
    for _ in range(3):
        assert f.call() == result
    assert len(source_moves) == 2


@pytest.mark.parametrize("action", ["stage-1.4.0", "restore-before-1.4.0", "stage-1.5.0", "restore-before-1.5.0", "stage-1.5.1", "restore-before-1.5.1", "stage-1.6.0", "latest", True, "https://example.test/release"])
def test_open_ended_or_future_action_has_no_authority(tmp_path, monkeypatch, action):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = action
    before = bootstrap._files(f.target)
    assert f.call()["state"] == "explicit_version_required"
    assert bootstrap._files(f.target) == before
    assert not bootstrap.receipt_path(f.target).exists()


def test_first_install_stages_without_ha_and_never_uses_restart_capable_updater(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch, existing=False)
    def forbidden(*args, **kwargs):
        pytest.fail("first installation must not call updater install/reconcile or HA")
    monkeypatch.setattr(care_update, "install", forbidden)
    monkeypatch.setattr(care_update, "reconcile", forbidden)
    import care_agent
    monkeypatch.setattr(care_agent, "api_call", forbidden)
    monkeypatch.setattr(care_agent, "get_supervisor_token", forbidden)
    result = f.call()
    assert result["state"] == "files_staged_awaiting_manual_restart"
    assert bootstrap.record(f.target)["action"] == "initial-1.5.3"
    assert bootstrap.record(f.target)["source_files"] is None
    assert not bootstrap._backup(f.target).exists()
    assert f.call() == result


def test_restart_capable_helpers_refuse_absent_source_and_legacy_first_receipt(tmp_path):
    stage, manifest, pin = release(tmp_path, "1.4.0")
    destination = tmp_path / "missing"
    def forbidden():
        pytest.fail("first-install helper must never request a restart or health loop")
    assert care_update.install(stage, destination, "1.4.0", manifest, pin, True,
                               forbidden, forbidden, lambda: True) == "manual_installation_required"
    assert not care_update.maintenance_allowed(None, lambda: True)
    care_runtime.atomic(tmp_path / ".iconic_home_update.json",
                        {"state": "checking", "from": None, "to": "1.4.0"})
    assert care_update.reconcile(destination, forbidden, forbidden, True, lambda: True) == "recovery_paused"


@pytest.mark.parametrize("boundary", ["before_source", "after_source", "after_candidate"])
def test_crash_boundaries_never_replay_file_effect_and_keep_previous_copy(tmp_path, monkeypatch, boundary):
    f = fixture(tmp_path, monkeypatch)
    before = bootstrap._files(f.target)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    original_replace = os.replace
    class ProcessLost(BaseException):
        pass
    def replace(src, dst):
        src, dst = Path(src), Path(dst)
        if boundary == "before_source" and src == f.target:
            raise ProcessLost()
        if boundary == "after_source" and dst == f.target:
            raise ProcessLost()
        result = original_replace(src, dst)
        if boundary == "after_candidate" and dst == f.target:
            raise ProcessLost()
        return result
    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(ProcessLost):
        f.call()
    assert bootstrap.record(f.target)["state"] == "intent"
    old_location = f.target if boundary == "before_source" else bootstrap._backup(f.target)
    assert bootstrap._files(old_location) == before
    after = (bootstrap._files(f.target), bootstrap._files(bootstrap._backup(f.target)))
    def no_effect(src, dst):
        assert Path(src) != f.target and Path(dst) != f.target, "lost completion must never replay a file swap"
        return original_replace(src, dst)
    monkeypatch.setattr(os, "replace", no_effect)
    assert f.call()["state"] == "unknown"
    assert f.call()["state"] == "unknown"
    assert (bootstrap._files(f.target), bootstrap._files(bootstrap._backup(f.target))) == after
    assert bootstrap.blocked(f.target)


def test_lost_process_new_process_reads_same_receipt_even_with_future_bundle(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    result = f.call()
    f.manifest.write_text('{"payload":{"version":"1.6.0"}}')
    options_path = tmp_path / "options.json"
    options_path.write_text(json.dumps(f.options))
    script = """import json,sys
from pathlib import Path
import care_bootstrap as b
b.OPTIONS=Path(sys.argv[5])
print(json.dumps(b.stage_once(Path(sys.argv[1]),archive=Path(sys.argv[2]),
 manifest=Path(sys.argv[3]),public_key=Path(sys.argv[4]),lock_path=Path(sys.argv[6]))))
"""
    env = {**os.environ, "PYTHONPATH": str(Path(bootstrap.__file__).parent)}
    replay = subprocess.run([sys.executable, "-c", script, str(f.cfg), str(f.archive), str(f.manifest),
                             str(f.public_key), str(options_path), str(f.lock)], env=env,
                            capture_output=True, text=True, timeout=10, check=True)
    assert json.loads(replay.stdout) == result
    assert bootstrap.record(f.target)["request_id"] == result["request_id"]


@pytest.mark.parametrize("reason", ["signature", "file_hash", "binding", "qualified_version", "old_journal", "symlink"])
def test_invalid_candidate_or_source_cannot_change_existing_component(tmp_path, monkeypatch, reason):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    if reason == "signature":
        envelope = json.loads(f.manifest.read_text())
        envelope["signature"] = "A" * 86
        f.manifest.write_text(json.dumps(envelope))
    elif reason == "file_hash":
        envelope = json.loads(f.manifest.read_text())
        # Keep the signature valid but alter the archive.
        with tarfile.open(f.archive, "w:gz") as tar:
            altered = tmp_path / "altered"
            altered.write_text("# altered")
            tar.add(altered, arcname="__init__.py")
    elif reason == "binding":
        bind(f.cfg, count=2)
    elif reason == "qualified_version":
        (f.target / "manifest.json").write_text('{"version":"1.3.0"}')
    elif reason == "old_journal":
        care_runtime.atomic(f.target.parent / ".iconic_home_update.json",
                            {"state": "checking_unknown", "from": "1.1.0", "to": "1.2.0"})
    else:
        (f.target / "external").symlink_to(tmp_path / "unrelated")
    before = {p.name: p.read_bytes() for p in f.target.iterdir() if p.is_file()}
    if reason in {"signature", "file_hash", "binding", "symlink"}:
        with pytest.raises(Exception):
            f.call()
    else:
        assert f.call()["state"] in {"native_window_required", "previous_update_requires_review"}
    assert {p.name: p.read_bytes() for p in f.target.iterdir() if p.is_file()} == before
    assert not bootstrap._backup(f.target).exists()


@pytest.mark.parametrize("change", ["source", "generation", "revoke"])
def test_cas_and_current_owner_choice_are_rechecked_after_durable_intent(tmp_path, monkeypatch, change):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    original_save = bootstrap._save
    def save(destination, row, state, **extra):
        result = original_save(destination, row, state, **extra)
        if state == "intent":
            if change == "source":
                (f.target / "__init__.py").write_text("# newer owner edit")
            elif change == "generation":
                bind(f.cfg, generation=3)
            else:
                f.options["bootstrap_action"] = "none"
        return result
    monkeypatch.setattr(bootstrap, "_save", save)
    assert f.call()["state"] == "conflict"
    assert not bootstrap._backup(f.target).exists()
    assert json.loads((f.target / "manifest.json").read_text())["version"] == "1.1.0"


def test_failed_intent_fsync_has_no_source_effect(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    before = bootstrap._files(f.target)
    def failed(*args, **kwargs):
        raise OSError("synthetic receipt fsync failure")
    monkeypatch.setattr(bootstrap, "atomic", failed)
    with pytest.raises(OSError):
        f.call()
    assert bootstrap._files(f.target) == before and not bootstrap._backup(f.target).exists()


def test_explicit_restore_is_exact_once_and_never_restarts(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    original = bootstrap._files(f.target)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    f.call()
    f.options["bootstrap_action"] = bootstrap.RESTORE_ACTION
    result = f.call()
    assert result["state"] == "files_restored_awaiting_manual_restart"
    assert result["restart_requested"] is False and bootstrap._files(f.target) == original
    assert bootstrap.record(f.target)["restore_request_id"]
    assert f.call() == result
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    assert f.call() == result  # Restoring files never renews the consumed stage choice.


def test_restore_never_overwrites_a_newer_owner_edit(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    f.call()
    (f.target / "__init__.py").write_text("# owner edit after staging")
    f.options["bootstrap_action"] = bootstrap.RESTORE_ACTION
    assert f.call()["state"] == "restore_conflict"
    assert (f.target / "__init__.py").read_text() == "# owner edit after staging"
    assert bootstrap._backup(f.target).exists()


@pytest.mark.parametrize("invalid", ["old_version", "unloaded", "binding", "files", "unsupported"])
def test_disk_staging_is_not_loaded_success(tmp_path, monkeypatch, invalid):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    f.call()
    calls = []
    def api(token, method, path, body=None):
        calls.append((method, path, body))
        if method == "POST":
            assert body["operation"] == "status", "activation verification is read-only"
            return 200, {"service_response": {"version": "1.1.0" if invalid == "old_version" else "1.5.3",
                        "supported": invalid != "unsupported", "ready": False, "boot_id": str(uuid.uuid4())}}
        return 200, [{**f.entry, "state": "setup_retry" if invalid == "unloaded" else "loaded"}]
    if invalid == "binding":
        bind(f.cfg, generation=3)
    if invalid == "files":
        (f.target / "__init__.py").write_text("# changed")
    assert not bootstrap.observe_loaded(SimpleNamespace(api_call=api), "synthetic", f.cfg, f.entry, f.state)
    assert bootstrap.record(f.target)["state"] == "files_staged_awaiting_manual_restart"


def test_read_only_native_loaded_evidence_settles_activation_with_auto_update_off(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch, existing=False)
    f.call()
    f.entry, f.state = bind(f.cfg)
    calls = []
    boot_id = str(uuid.uuid4())
    def api(token, method, path, body=None):
        calls.append((method, path, body))
        if method == "POST":
            assert path == care_maintenance.PATH and body["operation"] == "status"
            return 200, {"service_response": {"version": "1.5.3", "boot_id": boot_id,
                        "supported": True, "ready": False}}  # No approved update window is required for a read.
        assert path == "config/config_entries/entry"
        return 200, [{**f.entry, "state": "loaded"}]
    assert bootstrap.observe_loaded(SimpleNamespace(api_call=api), "synthetic", f.cfg, f.entry, f.state)
    row = bootstrap.record(f.target)
    assert row["state"] == "activated" and row["loaded_boot_id"] == boot_id
    assert not bootstrap.blocked(f.target) and f.options["auto_update"] is False
    assert len(calls) == 2
    assert not bootstrap.observe_loaded(SimpleNamespace(api_call=api), "synthetic", f.cfg, f.entry, f.state)
    assert len(calls) == 2 and f.call()["state"] == "activated"


def test_pending_bootstrap_blocks_genuine_signed_maintenance_worker_and_recovery(tmp_path, monkeypatch):
    f = maintenance_fixture(tmp_path, monkeypatch)
    apply(f)
    row = {"schema": bootstrap.SCHEMA, "state": "unknown", "target": "1.4.0",
           "request_id": "a" * 64, "release_id": "b" * 64, "files": {"__init__.py": "c" * 64},
           "from_version": "1.1.0"}
    care_runtime.atomic(bootstrap.receipt_path(f.target), row)
    previous_calls = len(f.calls)
    run(f)
    assert f.effects == 0 and len(f.calls) == previous_calls
    assert not f.target.with_name("iconic_home.rollback").exists()
    def forbidden():
        pytest.fail("pending bootstrap cannot enter restarting recovery")
    assert care_update.reconcile(f.target, forbidden, forbidden, True, lambda: True) == "recovery_paused"
    # Missing destination after an interrupted rename must not look like a new install.
    os.replace(f.target, f.target.with_name("held-original"))
    assert bootstrap.blocked(f.target)
    assert care_update.reconcile(f.target, forbidden, forbidden, True, lambda: True) == "recovery_paused"


@pytest.mark.parametrize("change", ["new_generation", "foreign_installation", "foreign_entry",
                                  "foreign_store_key", "same_generation_store_key", "generation_regression", "stale_state", "changes_during_read"])
def test_activation_repair_is_same_identity_monotonic_and_read_only(tmp_path, monkeypatch, change):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    f.call()
    original = bootstrap.record(f.target)["binding"]
    generation = 1 if change == "generation_regression" else 2 if change == "same_generation_store_key" else 3
    entry, state = bind(f.cfg, generation=generation)
    if change == "foreign_installation":
        state["installation_id"] = "33333333-3333-4333-8333-333333333333"
    if change == "foreign_entry":
        entry["entry_id"] = "another-entry"
    if change in {"foreign_store_key", "same_generation_store_key"}:
        entry["data"]["store_key"] = "another-store"
    if change == "new_generation":
        # The real config flow writes a generation-specific key and removes its predecessor.
        (f.cfg/".storage"/original["store_key"]).unlink()
    (f.cfg/".storage"/entry["data"]["store_key"]).write_text(json.dumps({"data":state}))
    (f.cfg/".storage/core.config_entries").write_text(json.dumps({"data":{"entries":[entry]}}))
    caller_state = f.state if change == "stale_state" else state
    calls = []
    def api(token, method, path, body=None):
        calls.append((method, path, body))
        if method == "POST":
            assert body["operation"] == "status"
            return 200, {"service_response":{"version":"1.5.3", "supported":True,
                                             "ready":False, "boot_id":str(uuid.uuid4())}}
        assert path == "config/config_entries/entry"
        if change == "changes_during_read":
            bind(f.cfg, generation=4)
        return 200, [{**entry, "state":"loaded"}]
    accepted = bootstrap.observe_loaded(SimpleNamespace(api_call=api), "synthetic", f.cfg, entry, caller_state)
    assert accepted is (change == "new_generation")
    row = bootstrap.record(f.target)
    assert row["binding"] == original  # Original one-shot authority remains immutable.
    if accepted:
        assert row["state"] == "activated" and row["activation_binding"]["generation"] == 3
        assert len(calls) == 2 and f.options["auto_update"] is False
    else:
        assert row["state"] == "files_staged_awaiting_manual_restart"
        assert "activation_binding" not in row


def test_read_only_repair_does_not_relax_exact_restore_binding(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    f.options["bootstrap_action"] = bootstrap.STAGE_ACTION
    f.call()
    candidate = bootstrap._files(f.target)
    bind(f.cfg, generation=3)
    f.options["bootstrap_action"] = bootstrap.RESTORE_ACTION
    assert f.call()["state"] == "restore_conflict"
    assert bootstrap._files(f.target) == candidate and bootstrap._backup(f.target).exists()
    assert bootstrap.record(f.target)["binding"]["generation"] == 2


@pytest.mark.parametrize("old_version", ["1.4.0", "1.5.0", "1.5.1", "1.5.2"])
def test_previous_receipt_is_read_only_and_never_approves_new_files(tmp_path, monkeypatch, old_version):
    # Produce a genuine signed historical stage/receipt from an earlier Care release.
    with monkeypatch.context() as old:
        old.setattr(bootstrap, "TARGET", old_version)
        old.setattr(bootstrap, "STAGE_ACTION", "stage-" + old_version)
        old.setattr(bootstrap, "RESTORE_ACTION", "restore-before-" + old_version)
        f = fixture(tmp_path, old)
        f.options["bootstrap_action"] = "stage-" + old_version
        old_result = f.call()
    monkeypatch.setattr(bootstrap, "LOCK", f.lock)
    before = bootstrap._files(f.target)
    assert bootstrap.TARGET == "1.5.3" and old_result["target"] == old_version
    assert f.call()["state"] == "explicit_version_required"
    assert bootstrap._files(f.target) == before
    f.options["bootstrap_action"] = "stage-1.5.3"
    assert f.call() == old_result and bootstrap._files(f.target) == before
    f.options["bootstrap_action"] = "restore-before-1.5.3"
    assert f.call()["state"] == "restore_unavailable" and bootstrap._files(f.target) == before
    calls = []
    def api(token, method, path, body=None):
        calls.append((method, path))
        if method == "POST":
            assert body["operation"] == "status"
            return 200, {"service_response": {"version": old_version, "supported": True,
                        "ready": False, "boot_id": str(uuid.uuid4())}}
        return 200, [{**f.entry, "state": "loaded"}]
    assert bootstrap.observe_loaded(SimpleNamespace(api_call=api), "synthetic", f.cfg, f.entry, f.state)
    assert len(calls) == 2 and not bootstrap.blocked(f.target)
    assert bootstrap.record(f.target)["target"] == old_version
    assert bootstrap.record(f.target)["request_id"] == old_result["request_id"]
    f.options["bootstrap_action"] = "stage-1.5.3"
    assert f.call()["state"] == "activated" and bootstrap._files(f.target) == before
