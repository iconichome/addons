"""Synthetic no-egress proof for Care delivery and candidate rollback.

Trigger: dropped ACK, process crash after a write, lookalike LAN device, tampered
release, HA restart that never becomes ready. Material impact: duplicate or
out-of-scope repair and a broken integration. The cheapest boundary proof uses
real journal files/signatures/atomic swaps with fake HA calls, never a house.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_runtime as care
import care_update as updater


def signed(payload, domain=b"helpdraft.iconic-home.care-policy/2\n"):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    return {"payload": payload, "key_id": hashlib.sha256(public).hexdigest(),
            "signature": b64(key.sign(domain + care.canonical(payload)))}, b64(public)


def directive(actions=None):
    now = int(time.time())
    return {"schema": "ha-care-directive/2", "id": "test-operation",
            "delivery_id": "lease-one", "actions": actions or ["scan_lan"],
            "permit_join_seconds": 254, "issued_at": now, "expires_at": now + 3600}


def test_durable_journal_unknown_restart_and_ack_loss(tmp_path):
    path = tmp_path / "journal.json"
    journal = care.Journal(path)
    d = directive()
    row = journal.accept(d, "home-one")
    journal.phase(row, "started")
    recovered = care.Journal(path)
    row = recovered.accept({**d, "delivery_id": "lease-two"}, "home-one")
    assert row["state"] == "unknown"
    assert row["results"][0]["code"] == "interrupted_after_start"
    recovered.acknowledge({"acknowledged_directive_id": d["id"], "acknowledged_state": "received"}, "home-one")
    assert "home-one|" + d["id"] in recovered.data["outbox"]
    recovered.acknowledge({"acknowledged_directive_id": d["id"], "acknowledged_state": "unknown"}, "home-one")
    assert not recovered.data["outbox"]
    with pytest.raises(ValueError, match="directive_changed"):
        recovered.accept({**d, "actions": ["permit_join"]}, "home-one")


@pytest.mark.parametrize("reason", ["manual", "local_pause", "expired", "scope", "signature", "action"])
def test_signed_policy_is_bound_to_home_scope_and_local_pause(reason):
    now = int(time.time())
    state = {"installation_id": "home-one", "generation": 1, "selection_revision": 1, "selection_hash": "a" * 64}
    d = directive()
    p = {"schema": "ha-care-policy/2", **state, "autonomy_mode": "concierge", "issued_at": now,
         "expires_at": now + 30, "directive_id": d["id"], "actions": d["actions"],
         "writes_enabled": True, "entity_ids": ["light.one"]}
    if reason == "manual":
        p["autonomy_mode"] = "manual"
    if reason == "expired":
        p["issued_at"], p["expires_at"] = now - 60, now - 30
    envelope, pin = signed(p)
    if reason == "scope":
        state["generation"] = 2
    if reason == "signature":
        envelope["payload"]["entity_ids"] = ["light.foreign"]
    if reason == "action":
        d["actions"] = ["permit_join"]
    with pytest.raises(Exception):
        care.verify_policy(envelope, pin, state, d, reason != "local_pause", now)


def test_matching_credential_is_required_and_partial_bridge_scope_cannot_reload(tmp_path):
    expected = {"protocol": "hue", "unique_id": "bridge-1", "mac": "AA:BB:CC"}
    assert not care.bridge_identity_matches(expected, {**expected, "open_port": 80})
    assert not care.bridge_identity_matches(expected, {**expected, "authenticated": True, "mac": "11:22:33"})
    assert care.bridge_identity_matches(expected, {**expected, "authenticated": True, "mac": "aa:bb:cc"})
    storage = tmp_path / ".storage"
    storage.mkdir()
    (storage / "core.entity_registry").write_text(json.dumps({"data": {"entities": [
        {"entity_id": "light.one", "config_entry_id": "mixed"},
        {"entity_id": "lock.front", "config_entry_id": "mixed"},
        {"entity_id": "light.two", "config_entry_id": "safe"}]}}))
    (storage / "core.device_registry").write_text('{"data":{"devices":[]}}')
    assert care.scoped_entries(tmp_path, ["light.one", "light.two"]) == {"safe"}


def test_http_accepted_reload_is_unknown_until_readback(tmp_path):
    storage = tmp_path / ".storage"
    storage.mkdir()
    (storage / "core.entity_registry").write_text('{"data":{"entities":[{"entity_id":"light.one","config_entry_id":"safe"}]}}')
    (storage / "core.device_registry").write_text('{"data":{"devices":[]}}')
    calls = []
    def api(token, method, path, body=None):
        calls.append((method, path))
        if path.endswith("/reload"):
            return 200, {}
        return 200, [{"entry_id": "safe", "domain": "hue", "state": "setup_retry"}]
    journal = care.Journal(tmp_path / "journal.json")
    d = directive(["reload_integrations"])
    row = journal.accept(d, "home-one")
    result = asyncio.run(care.execute_actions(d, {"expires_at": int(time.time()) + 30, "entity_ids": ["light.one"]},
        {"installation_id": "home-one"}, tmp_path, "synthetic-token", api, journal, row, {"auto_heal_bridges": True}, lambda: True))
    assert result == [{"action": "reload_integrations", "state": "unknown", "attempted": 1,
                       "recovered": 0, "code": "recovery_unconfirmed"}]
    assert sum(path.endswith("/reload") for _, path in calls) == 1


def test_pairing_deadline_is_durable_before_open_and_closure_is_not_renewal(tmp_path):
    journal = care.Journal(tmp_path / "journal.json")
    d = directive(["permit_join"])
    calls = []
    def api(token, method, path, body=None):
        if method == "POST":
            stored = json.loads(journal.path.read_text())
            assert stored["pairing"]["home-one"]["active_until"] > 0
            calls.append((path, body))
        if method == "GET":
            return 200, {"state": "off" if calls[-1][1].get("payload", "").find("false") >= 0 else "on"}
        return 200, {}
    row = journal.accept(d, "home-one")
    result = asyncio.run(care.execute_actions(d, {"expires_at": int(time.time()) + 30},
        {"installation_id": "home-one"}, tmp_path, "synthetic-token", api, journal, row, {}, lambda: True))
    assert result[0]["state"] == "verified"
    session = journal.data["pairing"]["home-one"]
    assert session["active_until"] - session["opened_at"] == 254
    session["active_until"] = int(time.time()) - 1
    asyncio.run(care.close_expired_pairing(journal, "synthetic-token", api))
    assert calls[-2][1]["duration"] == 0
    assert json.loads(calls[-1][1]["payload"])["value"] is False
    assert session["state"] == "closed"


def release(tmp_path, version="1.2.0"):
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "__init__.py").write_text("# audited candidate\n")
    (stage / "manifest.json").write_text(json.dumps({"version": version}))
    payload = {"schema": "iconic-home-release/1", "version": version,
               "files": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in stage.iterdir()}}
    manifest, pin = signed(payload, b"helpdraft.iconic-home.release/1\n")
    return stage, manifest, pin


def test_updater_honors_pause_no_downgrade_and_rejects_tamper(tmp_path):
    assert not updater.should_install("1.1.0", "1.2.0", False)
    assert not updater.should_install("2.0.0", "1.2.0", True)
    stage, manifest, pin = release(tmp_path)
    updater.verify_release(stage, manifest, pin, "1.2.0")
    (stage / "__init__.py").write_text("# tampered\n")
    with pytest.raises(ValueError, match="release_integrity_failed"):
        updater.verify_release(stage, manifest, pin, "1.2.0")


def test_failed_update_restores_last_good_and_preserves_failed_artifact(tmp_path):
    stage, manifest, pin = release(tmp_path)
    destination = tmp_path / "iconic_home"
    destination.mkdir()
    (destination / "manifest.json").write_text('{"version":"1.1.0"}')
    (destination / "__init__.py").write_text("# good original\n")
    verdicts = iter([False, True])
    result = updater.install(stage, destination, "1.2.0", manifest, pin, True, lambda: next(verdicts), lambda: True, maintenance_window=lambda: True)
    assert result == "rolled_back"
    assert json.loads((destination / "manifest.json").read_text())["version"] == "1.1.0"
    assert len(list(tmp_path.glob("iconic_home.failed-*"))) == 1
    assert json.loads((tmp_path / ".iconic_home_update.json").read_text())["state"] == "rolled_back"


def test_update_crash_after_rename_recovers_original(tmp_path):
    destination = tmp_path / "iconic_home"
    backup = tmp_path / "iconic_home.rollback"
    backup.mkdir()
    (backup / "manifest.json").write_text('{"version":"1.1.0"}')
    care.atomic(tmp_path / ".iconic_home_update.json", {"state": "staged", "from": "1.1.0", "to": "1.2.0"})
    assert updater.reconcile(destination, lambda: True, lambda: True, maintenance_window=lambda: True) == "rolled_back"
    assert json.loads((destination / "manifest.json").read_text())["version"] == "1.1.0"


def test_telemetry_filters_out_unselected_household_names():
    data = {"entity_hints": {"light.one": {"friendly_name": "Allowed"}, "lock.front": {"friendly_name": "Private"}},
            "broadlink_remotes": [{"name": "Private bedroom"}],
            "multi_gang_switches": [{"entity_ids": ["light.one", "light.foreign"]}],
            "light_groups": {"light.one": ["light.foreign"]}}
    clean = care.scoped_telemetry(data, {"selection": [{"entity_id": "light.one"}]})
    assert list(clean["entity_hints"]) == ["light.one"]
    assert clean["broadlink_remotes"] == clean["multi_gang_switches"] == []
    assert clean["light_groups"] == {}


def test_outbox_ack_is_partitioned_by_installation(tmp_path):
    journal = care.Journal(tmp_path / "journal.json")
    d = directive()
    journal.accept(d, "home-one")
    journal.accept(d, "home-two")
    journal.acknowledge({"acknowledged_directive_id": d["id"], "acknowledged_state": "received"}, "home-one")
    assert set(journal.data["outbox"]) == {"home-two|" + d["id"]}


def test_pre_swap_crash_does_not_claim_new_version_or_restart_original(tmp_path):
    destination = tmp_path / "iconic_home"
    destination.mkdir()
    (destination / "manifest.json").write_text('{"version":"1.1.0"}')
    care.atomic(tmp_path / ".iconic_home_update.json", {"state": "staged", "from": "1.1.0", "to": "1.2.0"})
    def no_restart():
        pytest.fail("untouched installation must not restart")
    assert updater.reconcile(destination, lambda: True, no_restart, maintenance_window=lambda: True) == "unchanged"


def test_repeated_failing_release_does_not_loop_physical_restarts(tmp_path):
    stage, manifest, pin = release(tmp_path)
    destination = tmp_path / "iconic_home"
    destination.mkdir()
    (destination / "manifest.json").write_text('{"version":"1.1.0"}')
    care.atomic(tmp_path / ".iconic_home_update.json", {"state": "rolled_back", "from": "1.1.0", "to": "1.2.0"})
    def no_restart():
        pytest.fail("failed release needs an explicit new release/reconciliation")
    assert updater.install(stage, destination, "1.2.0", manifest, pin, True, lambda: True, no_restart, maintenance_window=lambda: True) == "blocked"


@pytest.mark.parametrize("action,current", [("permit_join", False), ("scan_lan", True), ("reload_integrations", True)])
def test_local_pause_after_poll_prevents_maintenance_effect(tmp_path, action, current):
    journal = care.Journal(tmp_path / "journal.json")
    d = directive([action])
    row = journal.accept(d, "home-one")
    def no_api(*args):
        pytest.fail("revoked local writes cannot reach any effect")
    result = asyncio.run(care.execute_actions(d, {"expires_at": int(time.time()) + 30},
        {"installation_id": "home-one"}, tmp_path, "synthetic-token", no_api, journal, row, {}, lambda: current))
    assert result[0]["code"] == "local_policy_denied"


def test_new_local_update_opt_out_pauses_interrupted_recovery(tmp_path):
    destination = tmp_path / "iconic_home"
    destination.mkdir()
    (destination / "manifest.json").write_text('{"version":"1.2.0"}')
    backup = tmp_path / "iconic_home.rollback"
    backup.mkdir()
    (backup / "manifest.json").write_text('{"version":"1.1.0"}')
    care.atomic(tmp_path / ".iconic_home_update.json", {"state": "checking", "from": "1.1.0", "to": "1.2.0"})
    def no_restart():
        pytest.fail("current local opt-out must stop a pending automatic restart")
    assert updater.reconcile(destination, lambda: True, no_restart, allow_resume=False) == "recovery_paused"
    assert backup.exists() and json.loads((destination / "manifest.json").read_text())["version"] == "1.2.0"


def test_addon_reuses_only_bound_durable_enrollment_pin():
    _, public = signed({"synthetic": True})
    state = {"installation_id": "home-one", "generation": 2, "key_id": "a" * 64,
             "pairing_state": "active", "server_url": "https://home.example.test"}
    trust = {"schema": "home-policy-trust/1", "installation_id": "home-one", "generation": 2,
             "connector_key_id": "a" * 64, "issuer_origin": "https://home.example.test",
             "public_key": public, "key_id": hashlib.sha256(care.decode(public)).hexdigest()}
    state["policy_trust"] = trust
    assert care.pinned_policy_key({}, state) == public
    for changes in ({"generation": 3}, {"installation_id": "home-other"},
                    {"server_url": "http://home.example.test"}, {"key_id": "b" * 64},
                    {"pairing_state": "revoked"}, {"server_url": "https://different.example.test"}):
        assert care.pinned_policy_key({}, {**state, **changes}) == ""
    # A key supplied in an ordinary poll is never a pin source.
    assert care.pinned_policy_key({}, {**state, "policy_trust": {"public_key": public}}) == ""
