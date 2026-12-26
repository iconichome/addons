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


def zha_fixture(tmp_path, monkeypatch):
    import care_commissioning as commissioning
    storage = tmp_path / ".storage"; storage.mkdir(exist_ok=True)
    devices = [{"id": "coordinator", "config_entries": ["zha-loaded"], "identifiers": [["zha", "00:11:22:33:44:55:66:77"]], "via_device_id": None},
               {"id": "known-light", "config_entries": ["zha-loaded"], "identifiers": [["zha", "10:11:22:33:44:55:66:77"]], "via_device_id": "coordinator"}]
    entities = [{"entity_id": "light.one", "device_id": "known-light", "config_entry_id": "zha-loaded"}]
    def save():
        (storage / "core.device_registry").write_text(json.dumps({"data": {"devices": devices}}))
        (storage / "core.entity_registry").write_text(json.dumps({"data": {"entities": entities}}))
    save()
    entries = [{"entry_id": "zha-loaded", "domain": "zha", "state": "loaded"},
               {"entry_id": "zha-inactive", "domain": "zha", "state": "not_loaded"},
               {"entry_id": "mqtt", "domain": "mqtt", "state": "loaded"}]
    state = {"installation_id": "home-one", "generation": 8, "selection_revision": 1,
             "selection_hash": "a" * 64, "selection": [{"entity_id": "light.one"}]}
    native = {"ieee": "00:11:22:33:44:55:66:77", "device_reg_id": "coordinator", "nwk": 0, "active_coordinator": True}
    async def read_native(*args):return dict(native)
    monkeypatch.setattr(commissioning, "read_coordinator", read_native)
    target, reason = commissioning.target(tmp_path, entries, state, coordinator=native)
    assert reason == "ready"
    return commissioning, devices, entities, save, entries, state, target



def test_native_ha_2026_11_device_registry_ownership_is_supported(tmp_path, monkeypatch):
    mod, devices, _, save, entries, state, expected = zha_fixture(tmp_path, monkeypatch)
    # HA 2026.11.2 DeviceEntry.as_storage_fragment uses singular config_entry_id.
    for device in devices:
        device["config_entry_id"] = device.pop("config_entries")[0]
    save()
    observed, reason = mod.target(tmp_path, entries, state, coordinator=asyncio.run(mod.read_coordinator("synthetic")))
    assert reason == "ready", reason
    assert observed == expected
    # An orphan root is not the active coordinator; the live gateway identity remains decisive.
    devices.append({"id":"orphan","config_entry_id":"zha-loaded","identifiers":[["zha","aa:11:22:33:44:55:66:77"]],"via_device_id":None})
    baseline=[x["id"] for x in devices]
    devices.append({"id":"native-new","config_entry_id":"zha-loaded","identifiers":[["zha","bb:11:22:33:44:55:66:77"]],"via_device_id":"coordinator"})
    save()
    raw=json.loads((tmp_path/".storage"/"core.entity_registry").read_text())
    raw["data"]["entities"].append({"entity_id":"light.native_new","device_id":"native-new","config_entry_id":"zha-loaded","capabilities":{"supported_color_modes":["brightness"]}})
    (tmp_path/".storage"/"core.entity_registry").write_text(json.dumps(raw))
    assert mod.target(tmp_path,entries,state,coordinator=asyncio.run(mod.read_coordinator("synthetic")))[0]==expected
    candidates=mod.new_lights(tmp_path,{"baseline_device_ids":baseline,"target":expected})
    assert len(candidates)==1 and candidates[0]["entities"][0]["entity_id"]=="light.native_new"


def test_pairing_deadline_is_durable_before_open_and_closure_is_not_renewal(tmp_path, monkeypatch):
    mod, devices, entities, save, entries, state, target = zha_fixture(tmp_path, monkeypatch)
    clock = [int(time.time())]; monkeypatch.setattr(mod.time, "time", lambda: clock[0])
    journal = care.Journal(tmp_path / "journal.json")
    d = {**directive(["permit_join"]), "permit_join_seconds": 120, "permit_join_target": target}
    policy = {"expires_at": clock[0] + 30, "permit_join_seconds": 120, "permit_join_target": target,
              "observation_scope": "new_zha_light_metadata", "issued_at": int(time.time()), "observation_until": int(time.time()) + 1800}
    calls = []
    def api(token, method, path, body=None):
        if method == "GET": return 200, entries
        stored = json.loads(journal.path.read_text())
        assert stored["pairing"]["home-one"]["active_until"] == clock[0] + 120 if body["duration"] else True
        calls.append((path, body)); return 200, {}
    row = journal.accept(d, "home-one")
    result = asyncio.run(care.execute_actions(d, policy, state, tmp_path, "synthetic-token", api, journal, row,
                                             {"auto_heal_bridges": True}, lambda: True))
    assert result == [{"action": "permit_join", "state": "unknown", "code": "pairing_requested"}]
    assert calls == [("services/zha/permit", {"duration": 120, "ieee": target["ieee"]})]
    assert not any("mqtt" in path for path, _ in calls)
    # New native ZHA light, foreign network and old-device additions coexist.
    devices.extend([{"id": "new-light", "config_entries": ["zha-loaded"], "identifiers": [["zha", "20:11:22:33:44:55:66:77"]],
                     "via_device_id": "coordinator", "manufacturer": "Synthetic", "model": "Fixture lamp"},
                    {"id": "foreign", "config_entries": ["zha-loaded"], "identifiers": [["zha", "30:11:22:33:44:55:66:77"]], "via_device_id": "other"}])
    entities.extend([{"entity_id": "light.new", "device_id": "new-light", "config_entry_id": "zha-loaded", "capabilities": {"supported_color_modes": ["brightness", "rgb"]}},
                     {"entity_id": "light.foreign", "device_id": "foreign", "config_entry_id": "zha-loaded"},
                     {"entity_id": "switch.relay", "device_id": "new-light", "config_entry_id": "zha-loaded"},
                     {"entity_id": "light.old_extra", "device_id": "known-light", "config_entry_id": "zha-loaded"}]);save()
    clock[0] += 60
    mod.observe_session(journal, tmp_path, state, lambda: True)
    asyncio.run(mod.close_windows(journal, "synthetic-token", api, tmp_path))
    assert [x["entity_id"] for x in journal.data["pairing"]["home-one"]["candidates"][0]["entities"]] == ["light.new"]
    assert state["selection"] == [{"entity_id": "light.one"}]  # Metadata never changes native selection.
    # Restart recovers the same closure obligation; expiry cannot renew opening.
    recovered = care.Journal(journal.path); clock[0] += 61
    asyncio.run(mod.close_windows(recovered, "synthetic-token", api, tmp_path))
    asyncio.run(mod.close_windows(recovered, "synthetic-token", api, tmp_path))
    assert calls == [("services/zha/permit", {"duration": 120, "ieee": target["ieee"]}),
                     ("services/zha/permit", {"duration": 0, "ieee": target["ieee"]})]
    edge = mod.edge(tmp_path, entries, state, recovered, asyncio.run(mod.read_coordinator("synthetic")))
    assert edge["session"]["phase"] == "closed" and edge["session"]["evidence"] == "bounded_expiry"
    assert "baseline_device_ids" not in edge["session"]


@pytest.mark.parametrize("reason", ["two_loaded", "missing_ieee", "no_anchor", "wrong_target", "unsigned_target", "duration", "scope", "pause", "mixed_actions"])
def test_targeted_pairing_refuses_ambiguous_stale_or_unapproved_scope(tmp_path, monkeypatch, reason):
    mod, devices, entities, save, entries, state, target = zha_fixture(tmp_path, monkeypatch)
    d = {**directive(["permit_join"]), "permit_join_seconds": 120, "permit_join_target": target}
    policy = {"expires_at": int(time.time()) + 30, "permit_join_seconds": 120, "permit_join_target": target,
              "observation_scope": "new_zha_light_metadata", "issued_at": int(time.time()), "observation_until": int(time.time()) + 1800}
    if reason == "two_loaded": entries[1]["state"] = "loaded"
    if reason == "missing_ieee": devices[0]["identifiers"] = [];save()
    if reason == "no_anchor": state["selection"] = [{"entity_id": "light.foreign"}]
    if reason == "wrong_target":
        devices[0]["identifiers"] = [["zha", "99:11:22:33:44:55:66:77"]];save()
    if reason == "unsigned_target": policy.pop("permit_join_target")
    if reason == "duration": d["permit_join_seconds"] = 254
    if reason == "scope": policy.pop("observation_scope")
    if reason == "mixed_actions": d["actions"] = ["permit_join", "scan_lan"]
    calls = []
    def api(token, method, path, body=None):
        calls.append((method, path, body));return 200, entries
    journal = care.Journal(tmp_path / "journal.json")
    result = asyncio.run(mod.open_window(d, policy, state, tmp_path, "synthetic-token", api, journal, lambda: reason != "pause"))
    assert result["state"] in {"unsupported", "failed"}
    assert all(method != "POST" for method, _, _ in calls)


def test_pairing_policy_signature_binds_exact_coordinator_and_scope(tmp_path, monkeypatch):
    mod, _, _, _, _, state, target = zha_fixture(tmp_path, monkeypatch)
    now = int(time.time());d = {**directive(["permit_join"]), "permit_join_seconds": 120, "permit_join_target": target}
    p = {"schema": "ha-care-policy/2", **{k: state[k] for k in mod.BINDING}, "autonomy_mode": "advisor", "issued_at": now,
         "expires_at": now + 30, "directive_id": d["id"], "actions": d["actions"], "writes_enabled": True,
         "entity_ids": ["light.one"], "permit_join_target": target, "permit_join_seconds": 120, "observation_scope": "new_zha_light_metadata", "issued_at": int(time.time()), "observation_until": int(time.time()) + 1800}
    envelope, pin = signed(p)
    assert care.verify_policy(envelope, pin, state, d, True, now)["permit_join_target"] == target
    with pytest.raises(Exception):
        care.verify_policy(envelope, pin, state, {**d, "permit_join_target": {**target, "ieee": "99:11:22:33:44:55:66:77"}}, True, now)
    with pytest.raises(Exception):
        care.verify_policy(envelope, pin, {**state, "generation": 9}, d, True, now)


def test_pairing_close_refuses_replaced_coordinator_and_retries_only_zero(tmp_path, monkeypatch):
    mod, devices, _, save, entries, state, target = zha_fixture(tmp_path, monkeypatch)
    clock = [int(time.time())];monkeypatch.setattr(mod.time, "time", lambda: clock[0])
    journal = care.Journal(tmp_path / "journal.json");calls = []
    d = {**directive(["permit_join"]), "permit_join_seconds": 120, "permit_join_target": target}
    p = {"expires_at": clock[0] + 30, "permit_join_seconds": 120, "permit_join_target": target, "observation_scope": "new_zha_light_metadata", "issued_at": int(time.time()), "observation_until": int(time.time()) + 1800}
    def api(token, method, path, body=None):
        if method == "GET": return 200, entries
        calls.append(body);return (503 if body["duration"] == 0 else 200), {}
    asyncio.run(mod.open_window(d, p, state, tmp_path, "synthetic", api, journal, lambda: True));clock[0] += 121
    devices[0]["identifiers"] = [["zha", "99:11:22:33:44:55:66:77"]];save()
    asyncio.run(mod.close_windows(journal, "synthetic", api, tmp_path))
    assert len(calls) == 1 and journal.data["pairing"]["home-one"]["phase"] == "closure_unconfirmed"
    devices[0]["identifiers"] = [["zha", target["ieee"]]];save()
    asyncio.run(mod.close_windows(journal, "synthetic", api, tmp_path));asyncio.run(mod.close_windows(journal, "synthetic", api, tmp_path))
    assert [x["duration"] for x in calls] == [120, 0, 0]
    assert journal.data["pairing"]["home-one"]["phase"] == "closure_unconfirmed"


@pytest.mark.parametrize("revocation", ["consent", "selection", "option"])
def test_commissioning_revocation_closes_without_observing_or_retaining_new_metadata(tmp_path, monkeypatch, revocation):
    from types import SimpleNamespace
    mod, devices, entities, save, entries, state, target = zha_fixture(tmp_path, monkeypatch)
    now = int(time.time());journal = care.Journal(tmp_path / "journal.json")
    d = {**directive(["permit_join"]), "permit_join_seconds": 120, "permit_join_target": target}
    p = {"issued_at": now, "expires_at": now + 30, "observation_until": now + 1800, "permit_join_seconds": 120,
         "permit_join_target": target, "observation_scope": "new_zha_light_metadata"}
    calls=[]
    def api(token, method, path, body=None):
        if method == "GET": return 200, entries
        calls.append(body);return 200, {}
    asyncio.run(mod.open_window(d, p, state, tmp_path, "synthetic", api, journal, lambda: True))
    stored={**state, "pairing_state": "active"}
    opts={"auto_heal_bridges": True, "care_policy_public_key": base64.urlsafe_b64encode(b"x" * 32).decode().rstrip("=")}
    local={"entry_id": "local-entry", "domain": "iconic_home", "data": {"store_key": "iconic_fixture"}, "options": {"writes_enabled": True}}
    if revocation == "consent": stored["pairing_state"]="revoked"
    if revocation == "selection": stored["selection_revision"] += 1
    if revocation == "option": local["options"]["writes_enabled"] = False
    (tmp_path / ".storage" / "iconic_fixture").write_text(json.dumps({"data": stored}))
    agent=SimpleNamespace(load_options=lambda: opts, read_stored_entries=lambda _: {"local-entry": local})
    current=lambda: care.commissioning_current(agent, tmp_path, state)
    assert current() is False
    monkeypatch.setattr(mod,"new_lights",lambda *_: (_ for _ in ()).throw(AssertionError("revoked metadata must not be read")))
    mod.observe_session(journal,tmp_path,state,current)
    asyncio.run(mod.close_windows(journal,"synthetic",api,tmp_path,lambda _: current()))
    row=journal.data["pairing"]["home-one"]
    assert calls == [{"duration":120,"ieee":target["ieee"]},{"duration":0,"ieee":target["ieee"]}]
    assert row["phase"]=="closed" and row["evidence"]=="local_revocation"
    assert row["candidates"]==[] and "baseline_device_ids" not in row


def test_commissioning_retention_removes_candidate_identity_baseline_and_closed_target(tmp_path, monkeypatch):
    mod, _, _, _, entries, state, target = zha_fixture(tmp_path, monkeypatch)
    clock=[int(time.time())];monkeypatch.setattr(mod.time,"time",lambda:clock[0])
    journal=care.Journal(tmp_path / "journal.json")
    d={**directive(["permit_join"]),"permit_join_seconds":120,"permit_join_target":target}
    p={"issued_at":clock[0],"expires_at":clock[0]+30,"observation_until":clock[0]+1800,"permit_join_seconds":120,
       "permit_join_target":target,"observation_scope":"new_zha_light_metadata"}
    def api(token,method,path,body=None):return 200, entries if method=="GET" else {}
    asyncio.run(mod.open_window(d,p,state,tmp_path,"synthetic",api,journal,lambda:True))
    row=journal.data["pairing"]["home-one"];row["candidates"]=[{"ieee":"77:66:55:44:33:22:11:00","name":"private candidate"}];journal.save()
    clock[0]+=1801
    asyncio.run(mod.close_windows(journal,"synthetic",api,tmp_path))
    raw=journal.path.read_text()
    assert "private candidate" not in raw and "77:66:55:44:33:22:11:00" not in raw
    assert "baseline_device_ids" not in raw and '"target":' not in raw
    assert mod.edge(tmp_path,entries,state,journal)["session"] is None
    assert row["phase"]=="closed" and row["target_reference"]==target["reference"]
    # The next poll and process restart must not misroute a redacted modern tombstone
    # into the legacy multi-protocol closer merely because target was erased.
    recovered = care.Journal(journal.path)
    def no_effect(*args):
        pytest.fail("a closed retained tombstone must cause no HA effect or metadata read")
    asyncio.run(mod.close_windows(recovered, "synthetic", no_effect, tmp_path))
    asyncio.run(care.close_expired_pairing(recovered, "synthetic", no_effect))
    assert recovered.data["pairing"]["home-one"]["phase"] == "closed"



@pytest.mark.parametrize("reason", ["missing", "inactive", "duplicate", "wrong_ieee", "wrong_device", "wrong_nwk", "foreign_owner", "conflicting_owner", "revoked_during_read"])
def test_live_zha_identity_is_required_at_the_only_open_effect(tmp_path, monkeypatch, reason):
    mod, devices, _, save, entries, state, target = zha_fixture(tmp_path, monkeypatch)
    native = asyncio.run(mod.read_coordinator("synthetic"));current = [True]
    if reason == "inactive":native["active_coordinator"] = False
    if reason == "wrong_ieee":native["ieee"] = "99:11:22:33:44:55:66:77"
    if reason == "wrong_device":native["device_reg_id"] = "foreign"
    if reason == "wrong_nwk":native["nwk"] = 1
    if reason == "foreign_owner":devices[0]["config_entry_id"] = "foreign";devices[0].pop("config_entries");save()
    if reason == "conflicting_owner":devices[0]["config_entry_id"] = "foreign";save()
    async def read_native(*args):
        if reason == "revoked_during_read":current[0] = False
        return None if reason == "missing" else mod.coordinator_from_native_devices([native, native] if reason == "duplicate" else [native])
    monkeypatch.setattr(mod, "read_coordinator", read_native)
    now = int(time.time());d={**directive(["permit_join"]),"permit_join_seconds":120,"permit_join_target":target}
    policy={"issued_at":now,"expires_at":now+30,"observation_until":now+1800,"permit_join_seconds":120,
            "permit_join_target":target,"observation_scope":"new_zha_light_metadata"}
    calls=[]
    def api(token, method, path, body=None):calls.append(method);return 200, entries
    journal=care.Journal(tmp_path / "journal.json")
    result=asyncio.run(mod.open_window(d,policy,state,tmp_path,"synthetic",api,journal,lambda:current[0]))
    assert result["state"] in {"unsupported", "failed"}
    assert "POST" not in calls and not journal.data["pairing"]


@pytest.mark.parametrize("failure", [None,"auth","message_id","not_success","duplicate","transport"])
def test_native_zha_websocket_identity_has_one_fixed_read_and_no_radio_commands(failure):
    import care_commissioning as mod
    native={"ieee":"00:11:22:33:44:55:66:77","device_reg_id":"coordinator","active_coordinator":True,"nwk":0,
            "name":"local only","neighbors":[{"ieee":"private neighbor"}]}
    auth={"type":"auth_invalid" if failure=="auth" else "auth_ok"}
    result={"type":"result","id":2 if failure=="message_id" else 1,"success":failure!="not_success",
            "result":[native,native] if failure=="duplicate" else [native]}
    replies=iter([{"type":"auth_required"},auth,result]);sent=[];closed=[]
    class Socket:
        async def __aenter__(self):return self
        async def __aexit__(self,*args):closed.append(True)
        async def receive_json(self):
            if failure=="transport":raise TimeoutError()
            return next(replies)
        async def send_json(self,value):sent.append(value)
    class Client:
        def ws_connect(self,url,**kwargs):
            assert url=="ws://supervisor/core/websocket"
            assert kwargs=={"headers":{"Authorization":"Bearer synthetic"},"max_msg_size":4*1024*1024}
            return Socket()
    observed=asyncio.run(mod.read_coordinator("synthetic",Client()))
    if failure is None:
        assert observed=={k:native[k] for k in ("ieee","device_reg_id","active_coordinator","nwk")}
    else:assert observed is None
    assert closed==[True]
    assert all(x["type"] in {"auth","zha/devices"} for x in sent)
    assert [x for x in sent if x["type"]=="zha/devices"] == ([] if failure in {"auth","transport"} else [{"id":1,"type":"zha/devices"}])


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


def test_idle_coordinator_evidence_uses_both_clocks_and_never_reuses_a_session(monkeypatch):
    import care_runtime as runtime
    now = 1700000000
    monkeypatch.setattr(runtime.time, "time", lambda: now)
    edge = {"observed_at": now - 59, "session": None}
    cached = {"at": 100, "commissioning": edge}
    assert runtime._coordinator_current(cached, 159.99)
    assert not runtime._coordinator_current(cached, 160)
    assert not runtime._coordinator_current(cached, 99)
    for stale in (None, False, "old", now - 60, now + 1):
        assert not runtime._coordinator_current({**cached, "commissioning": {"observed_at": stale}}, 101)
    edge["session"] = {"phase": "closed"}
    assert not runtime._coordinator_current(cached, 101)
