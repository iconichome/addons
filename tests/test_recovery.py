"""A new component fails after the native restart, or Care loses power during recovery.
Material risk: an unapproved/repeated whole-host restart or overwriting newer configuration.
Cheapest boundary proof uses genuine signatures, filesystem swaps and durable journals with
finite native/Supervisor transport recorders. Actual native bad-start/120s recovery is a
separate mandatory isolated HA qualification; these tests do not claim that result.
"""
from __future__ import annotations
import copy
import io
import json
import time
import uuid
from types import SimpleNamespace
import pytest
from test_software_maintenance import fixture as legacy_fixture
import care_maintenance as maintenance
import care_recovery as recovery
import maintenance_snapshot as snapshot
import software_maintenance as policy


def fixture(tmp_path, monkeypatch):
    f = legacy_fixture(tmp_path, monkeypatch)
    f.clock = [int(time.time())]
    monkeypatch.setattr(time, "time", lambda: f.clock[0])
    monkeypatch.setattr(recovery, "UPDATE_LOCK", tmp_path / "recovery.lock")
    (f.cfg / "automations.yaml").write_text("[]\n")
    (f.cfg / "scenes.yaml").write_text("[]\n")
    (f.cfg / "configuration.yaml").write_text("automation: !include automations.yaml\nscene: !include scenes.yaml\n")
    f.restart_calls = []
    f.broken = False
    f.probe = None
    f.grant = f.sign("recovery", schema=policy.RECOVERY_SCHEMA, profile=policy.RECOVERY_PROFILE,
        grant_id=str(uuid.uuid4()), expires_at=f.clock[0] + 600, max_recovery_restarts=1,
        health_seconds=120, configuration_scope=policy.CONFIGURATION_SCOPE)
    f.window = f.sign(recovery_profile=policy.RECOVERY_PROFILE)
    f.permit = f.sign("permit", recovery=f.grant)
    original_api = f.agent.api_call
    def persist():
        (f.cfg / ".storage/proof").write_text(json.dumps({"data": f.state}))
    def api(token, method, path, body=None):
        if path == "config/config_entries/entry" and f.broken:
            return 200, [{"domain": "iconic_home", "entry_id": "entry", "state": "setup_error"}]
        if path == maintenance.PATH:
            op = body["operation"]
            if op in {"probe", "finish"}:
                if f.probe is None:
                    return 400, {"error": "synthetic component unavailable"}
                result = dict(f.probe, nonce=body["nonce"])
                if op == "finish":
                    result["state"] = "verified" if body["phase"] == "install" else "rolled_back"
                    row = f.state[recovery.NATIVE_JOURNAL][f.permit["payload"]["window_id"]]
                    row["recovery"]["state"] = result["state"]
                    persist()
                return 200, {"service_response": result}
            if f.broken and op in {"apply", "status", "prepare"}:
                return 400, {"error": "synthetic component unavailable"}
            if op == "prepare":
                code, response = original_api(token, method, path, body)
                prepared = response["service_response"]
                grant = body["permit"]["payload"]["recovery"]
                authority = {"schema": "home-software-maintenance-recovery-authority/1", "grant": grant,
                    "grant_sha256": snapshot.digest(grant),
                    "binding": {"entry_id": "entry", "store_key": "proof", **{k: f.state[k] for k in policy.BINDING}},
                    "before": snapshot.component(f.target),
                    "candidate": snapshot.release(body["candidate"]["release"], body["candidate"]["public_key"], body["permit"]["payload"]),
                    "configuration": snapshot.configuration(f.cfg), "capabilities": ["inventory.read", "maintenance.recovery.v1"],
                    "before_boot_id": f.boot, "state": "prepared", "restart_revoked": False, "ticket": prepared["ticket"]}
                f.state[recovery.NATIVE_JOURNAL] = {prepared["window_id"]: {"recovery": copy.deepcopy(authority),
                    "phases": {"install": {"state": "prepared"}}}}
                persist()
                prepared["recovery"] = authority
                return code, response
            if op == "restart":
                row = f.state[recovery.NATIVE_JOURNAL][body["permit"]["payload"]["window_id"]]
                row["recovery"].update(state="armed", armed_at=f.clock[0])
                row["phases"]["install"]["state"] = "dispatched"
                persist()
        return original_api(token, method, path, body)
    f.agent.api_call = api
    class Opener:
        def open(self, request, timeout):
            stored = maintenance.Journal(f.journal.path).operation(f.state, f.permit["payload"]["window_id"])
            assert stored["rollback_dispatched"] is True and stored["recovery_phase"] == "rollback_dispatch_intent"
            assert request.full_url == "http://supervisor/core/restart" and request.method == "POST" and request.data == b"{}"
            assert snapshot.component(f.target) == stored["recovery"]["before"]
            f.restart_calls.append(request.full_url)
            return io.BytesIO(b'{"result":"ok"}')
    monkeypatch.setattr(recovery, "build_opener", lambda *handlers: Opener())
    f.persist = persist
    maintenance.apply_window(f.agent, "fixture-token", f.state, f.options, f.journal, f.window)
    return f


def start(f):
    maintenance.run_update(f.agent, "fixture-token", f.cfg, f.entry, f.state, f.options, f.journal, f.permit)
    return f.journal.operation(f.state, f.permit["payload"]["window_id"])


def advance(f):
    return recovery.advance(f.agent, "fixture-token", f.cfg, f.entry, f.state, f.journal)


def test_bound_native_arm_restores_exact_component_once_and_keeps_configuration(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    row = start(f)
    assert row["recovery_phase"] == "awaiting_candidate" and f.effects == 1
    destination, before, failed, config = recovery.paths(f.cfg, row["recovery"])
    assert before.exists() and not failed.exists()
    assert (config / "automations.yaml").read_bytes() == b"[]\n"
    f.broken = True; f.clock[0] += 6
    assert advance(f)
    assert len(f.restart_calls) == 1 and snapshot.component(destination) == row["recovery"]["before"]
    assert snapshot.component(failed) == row["recovery"]["candidate"]
    assert (f.cfg / "automations.yaml").read_bytes() == b"[]\n"
    original_native = f.state[recovery.NATIVE_JOURNAL]
    f.journal = maintenance.Journal(f.journal.path)
    for _ in range(3):
        advance(f)
    assert len(f.restart_calls) == 1 and f.state[recovery.NATIVE_JOURNAL] == original_native
    assert row["status"] != "rolled_back"  # An accepted restart is not recovered health.


@pytest.mark.parametrize("boundary", ["expiry", "local_optout", "generation", "selection", "manual_yaml", "include", "native_manual", "no_arm"])
def test_recovery_refuses_changed_or_expired_authority_without_overwriting_anything(tmp_path, monkeypatch, boundary):
    f = fixture(tmp_path, monkeypatch); row = start(f)
    f.broken = True; f.clock[0] += 6
    if boundary == "expiry": f.clock[0] += 600
    elif boundary == "local_optout": f.options["auto_update"] = False
    elif boundary == "generation": f.state["generation"] += 1; f.persist()
    elif boundary == "selection": f.state["selection_revision"] += 1; f.persist()
    elif boundary == "manual_yaml": (f.cfg / "automations.yaml").write_text("- id: later-owner-edit\n")
    elif boundary == "include": (f.cfg / "configuration.yaml").write_text("automation: !include other.yaml\n")
    else:
        native = f.state[recovery.NATIVE_JOURNAL][row["window_id"]]
        if boundary == "native_manual": native["recovery"]["restart_revoked"] = True
        else: native["recovery"]["state"] = "prepared"
        f.persist()
    before = {name: (f.cfg / name).read_bytes() for name in ("automations.yaml", "scenes.yaml", "configuration.yaml")}
    recovery.advance(f.agent, "fixture-token", f.cfg, f.entry, f.state, f.journal)
    assert not f.restart_calls and snapshot.component(f.target) == row["recovery"]["candidate"]
    assert all((f.cfg / name).read_bytes() == value for name, value in before.items())


def test_signed_revoke_is_durable_without_native_ack_and_blocks_recovery(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch); row = start(f)
    f.broken = True; f.clock[0] += 6
    closing = f.sign(enabled=False, recovery_profile=policy.RECOVERY_PROFILE,
                     not_before=f.window["payload"]["not_before"], window_expires_at=f.window["payload"]["window_expires_at"])
    with pytest.raises(ValueError, match="native_maintenance_unavailable"):
        maintenance.apply_window(f.agent, "fixture-token", f.state, f.options, f.journal, closing)
    reopened = maintenance.Journal(f.journal.path)
    assert reopened.cache(f.state)["payload"]["enabled"] is False
    assert reopened.cache(f.state)["native_applied"] is False
    f.journal = reopened
    advance(f)
    assert not f.restart_calls and snapshot.component(f.target) == row["recovery"]["candidate"]
    edge = maintenance.observe(f.agent, "fixture-token", f.cfg, f.entry, f.state, f.options, f.journal)
    assert "application" not in edge


def test_partial_restore_resumes_only_the_unperformed_rename_after_crash(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch); row = start(f)
    f.broken = True; f.clock[0] += 6
    real_replace = recovery.os.replace
    calls = []
    _, component_before, _, _ = recovery.paths(f.cfg, row["recovery"])
    def crash_before_second(source, target):
        if source in {f.target, component_before}:
            calls.append((source, target))
            if len(calls) == 2:
                raise SystemExit("synthetic power loss")
        real_replace(source, target)
    with monkeypatch.context() as m:
        m.setattr(recovery.os, "replace", crash_before_second)
        with pytest.raises(SystemExit):
            recovery._restore(f.agent, f.cfg, f.entry, f.state, f.journal, row)
    f.journal = maintenance.Journal(f.journal.path)
    row = f.journal.operation(f.state, row["window_id"])
    assert row["recovery_phase"] == "restore_intent"
    assert not f.target.exists() and component_before.exists()
    advance(f)
    assert snapshot.component(f.target) == row["recovery"]["before"] and len(f.restart_calls) == 1
    assert len(calls) == 2


def test_crash_after_restart_intent_is_unknown_and_never_resends(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch); row = start(f)
    f.broken = True; f.clock[0] += 6
    recovery._restore(f.agent, f.cfg, f.entry, f.state, f.journal, row)
    def lost(*args): raise SystemExit("synthetic exit before HTTP call")
    with monkeypatch.context() as m:
        m.setattr(recovery, "build_opener", lost)
        with pytest.raises(SystemExit):
            recovery._restart_restored_once(f.agent, "fixture-token", f.cfg, f.entry, f.state, f.journal, row)
    f.journal = maintenance.Journal(f.journal.path)
    f.clock[0] += 301
    advance(f); advance(f)
    stored = f.journal.operation(f.state, row["window_id"])
    assert stored["rollback_dispatched"] and stored["status"] == "unknown" and not f.restart_calls


def test_healthy_readback_needs_full_native_health_period_and_distinct_boot(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch); row = start(f)
    authority = row["recovery"]
    f.probe = {"schema": "home-software-maintenance-health/1", "healthy": True, "complete": False,
        "stable_seconds": 119, "samples": 5, "version": authority["candidate"]["version"],
        "boot_id": str(uuid.uuid4()), "entry_id": "entry", "component_sha256": authority["candidate"]["sha256"],
        "configuration_sha256": authority["configuration"]["sha256"], "capabilities": authority["capabilities"]}
    advance(f)
    assert row["status"] != "verified"
    f.probe.update(complete=True, stable_seconds=120)
    advance(f)
    assert row["status"] == "verified" and row["health_seconds"] == 120 and not f.restart_calls
    evidence = maintenance.Journal.receipt(row)["recovery"]
    assert evidence["grant_id"] == f.grant["payload"]["grant_id"]
    assert evidence["grant_sha256"] == snapshot.digest(f.grant)
    assert evidence["health_seconds"] == 120 and evidence["health_samples"] == 5


def test_grant_is_not_reissued_or_extended_by_a_new_permit(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    grant = policy.verify_permit(f.permit, f.state, f.public, f.journal.cache(f.state), f.clock[0])["recovery"]
    assert grant == f.grant
    f.clock[0] += 601
    renewed_permit = f.sign("permit", recovery=f.grant)
    with pytest.raises(ValueError):
        policy.verify_permit(renewed_permit, f.state, f.public, f.journal.cache(f.state), f.clock[0])


@pytest.mark.parametrize("reply_kind", ["current", "revoked", "invalid_signature", "storage_failure"])
def test_actual_poll_reconciles_only_original_arm_after_durable_signed_fence(tmp_path, monkeypatch, reply_kind):
    import asyncio
    import base64
    import hashlib
    import care_agent
    import care_runtime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
    f = fixture(tmp_path, monkeypatch)
    connector = Ed25519PrivateKey.generate()
    f.state.update(server_url="https://house.example.test", private_key=base64.urlsafe_b64encode(
        connector.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode().rstrip("="))
    f.persist()
    row = start(f)
    f.broken = True; f.clock[0] += 6
    maintenance_class, care_class = maintenance.Journal, care_runtime.Journal
    monkeypatch.setattr(maintenance, "Journal", lambda path=f.journal.path: maintenance_class(path))
    monkeypatch.setattr(care_runtime, "Journal", lambda: care_class(tmp_path / "care.json"))
    f.agent.build_signed_connector_headers = care_agent.build_signed_connector_headers
    f.agent.CONNECTOR_STATUS_PATH = care_agent.CONNECTOR_STATUS_PATH
    f.agent.aiohttp = SimpleNamespace(ClientTimeout=lambda **kwargs: kwargs)
    window = f.sign(enabled=reply_kind != "revoked", recovery_profile=policy.RECOVERY_PROFILE,
        not_before=f.window["payload"]["not_before"], window_expires_at=f.window["payload"]["window_expires_at"])
    if reply_kind == "invalid_signature":
        window["signature"] = "A" * 86
    if reply_kind == "storage_failure":
        def fail_save(self):
            raise OSError("synthetic durable fence unavailable")
        monkeypatch.setattr(maintenance_class, "save", fail_save)
    sent = []
    class Response:
        status = 200
        def __init__(self, value): self.value = value
        async def __aenter__(self): return self
        async def __aexit__(self, *args): pass
        async def json(self, **kwargs): return self.value
    class Session:
        def post(self, url, *, data, headers, **kwargs):
            assert url == f.state["server_url"] + f.agent.CONNECTOR_STATUS_PATH
            signature = (f"POST\n{f.agent.CONNECTOR_STATUS_PATH}\n{headers['X-HA-Timestamp']}\n"
                         f"{headers['X-HA-Nonce']}\n{hashlib.sha256(data).hexdigest()}").encode()
            connector.public_key().verify(care_runtime.decode(headers["X-HA-Signature"]), signature)
            packet = json.loads(data); sent.append(packet)
            return Response({"request_id": packet["request_id"], "maintenance_window": window,
                             "maintenance_permit": f.permit, "directive": None})
    asyncio.run(care_runtime.poll_entries(f.agent, "fixture-token", f.cfg, Session()))
    assert len(sent) == 1 and "application" not in sent[0]["maintenance"]
    stored = maintenance_class(f.journal.path)
    if reply_kind == "current":
        assert len(f.restart_calls) == 1
        assert snapshot.component(f.target) == row["recovery"]["before"]
        assert stored.cache(f.state)["native_applied"] is False
        assert stored.operation(f.state, row["window_id"])["rollback_dispatched"] is True
    else:
        assert not f.restart_calls and snapshot.component(f.target) == row["recovery"]["candidate"]
        if reply_kind == "revoked":
            assert stored.cache(f.state)["payload"]["enabled"] is False
    assert f.effects == 1  # A pending native ACK never starts the offered new install permit.


def test_legacy_care_downgrade_receipt_cannot_skip_native_health_for_new_profile(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch); row = start(f)
    # Care1.9 recognized only version/new boot and could mutate this shared journal.
    row.update(status="verified", version_after=row["to_version"], boot_id=str(uuid.uuid4()))
    receipt = maintenance.Journal.receipt(row)
    assert receipt["status"] == "unknown" and receipt["version_after"] is None and "recovery" not in receipt
    authority = row["recovery"]
    f.probe = {"schema": "home-software-maintenance-health/1", "healthy": True, "complete": True,
        "stable_seconds": 120, "samples": 6, "version": authority["candidate"]["version"],
        "boot_id": row["boot_id"], "entry_id": "entry", "component_sha256": authority["candidate"]["sha256"],
        "configuration_sha256": authority["configuration"]["sha256"], "capabilities": authority["capabilities"]}
    advance(f)
    receipt = maintenance.Journal.receipt(row)
    assert receipt["status"] == "verified" and receipt["recovery"]["health_seconds"] == 120
    assert f.effects == 1 and not f.restart_calls
