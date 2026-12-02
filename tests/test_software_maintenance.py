"""Trigger: a signed approved update is staged, revoked, or loses the local dispatch response.
Impact: duplicate HA restart or fabricated success. Boundary: actual updater, archive/signature,
disk swap/journal and typed native adapter; the HA API is a synthetic finite recorder. No network.
"""
from __future__ import annotations
import base64
import hashlib
import json
import sys
import tarfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_maintenance as maintenance
import care_update as updater
import software_maintenance as policy
from test_care_execution import release


def fixture(tmp_path, monkeypatch):
    stage, manifest, release_pin = release(tmp_path)
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for path in stage.iterdir():
            tar.add(path, arcname=path.name)
    cfg = tmp_path / "config"
    (cfg / ".storage").mkdir(parents=True)
    target = cfg / "custom_components/iconic_home"
    target.mkdir(parents=True)
    (target / "manifest.json").write_text('{"version":"1.1.0"}')
    (target / "__init__.py").write_text("# original")
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pin = base64.urlsafe_b64encode(public).decode().rstrip("=")
    state = {"pairing_state": "active", "installation_id": str(uuid.uuid4()), "generation": 2,
             "selection_revision": 3, "selection_hash": "a" * 64}
    (cfg / ".storage/proof").write_text(json.dumps({"data": state}))
    entry = {"entry_id": "entry", "domain": "iconic_home", "disabled_by": None,
             "data": {"store_key": "proof"}, "options": {"writes_enabled": True}}
    options = {"auto_update": True, "care_policy_public_key": pin}
    journal = maintenance.Journal(tmp_path / "maintenance.json")
    f = SimpleNamespace(ready=True, supported=True, ack=None, cache=None, effects=0, calls=[], lose=False,
                        version="1.1.0", boot=str(uuid.uuid4()), ticket=None, key=key, public=public,
                        state=state, entry=entry, cfg=cfg, target=target, options=options, journal=journal,
                        release=manifest, release_id=hashlib.sha256(policy.canonical(manifest["payload"])).hexdigest())
    def sign(kind="window", **changes):
        now = int(time.time())
        p = {k: state[k] for k in policy.BINDING}
        p.update(schema=policy.WINDOW_SCHEMA if kind == "window" else policy.PERMIT_SCHEMA,
            purpose="software_maintenance", window_id="22222222-2222-4222-8222-222222222222", revision=1,
            release_id=f.release_id, release_key_id=manifest["key_id"], version="1.2.0", from_version="1.1.0",
            issued_at=now, expires_at=now+(180 if kind == "window" else 30))
        if kind == "window": p.update(enabled=True, not_before=now, window_expires_at=now+900)
        p.update(changes)
        domain=("helpdraft.iconic-home.software-maintenance-"+kind+"/1\n").encode()
        return {"payload":p, "key_id":hashlib.sha256(public).hexdigest(),
                "signature":base64.urlsafe_b64encode(key.sign(domain+policy.canonical(p))).decode().rstrip("=")}
    def status():
        r={"supported":f.supported,"ready":f.ready,"code":"ready" if f.ready else "manual_override",
           "version":f.version,"boot_id":f.boot}
        if f.ack is not None:r["application"]=f.ack
        return r
    def api(token, method, path, body=None):
        f.calls.append((method,path,body))
        if path=="config/config_entries/entry":
            return 200,[{"domain":"iconic_home","entry_id":"entry","state":"loaded"}]
        assert path==maintenance.PATH, "the owner-window path must never fall back to bare HA restart"
        op=body["operation"]
        if op=="status":result=status()
        elif op=="apply":
            f.cache=policy.verify_window(body["window"],state,public,time.time(),f.cache)
            f.ack=policy.application(f.cache,state)
            result=status()
        elif op=="prepare":
            if not f.ready:return 400,{"error":"preflight"}
            p=policy.verify_permit(body["permit"],state,public,f.cache,time.time())
            f.ticket=str(uuid.uuid4())
            result={"ticket":f.ticket,"window_id":p["window_id"],"revision":p["revision"],
                    "phase":body["phase"],"expires_at":p["expires_at"],"boot_id":f.boot}
        elif op=="restart":
            assert body["ticket"]==f.ticket
            assert json.loads(journal.path.read_text())["operations"][journal.binding(state)+"|"+body["permit"]["payload"]["window_id"]]["dispatched"]
            f.effects+=1
            f.version=maintenance.disk_version(cfg)
            f.boot=str(uuid.uuid4())
            if f.lose:raise TimeoutError("synthetic response lost")
            result={"state":"dispatched","window_id":body["permit"]["payload"]["window_id"],"phase":body["phase"]}
        else:raise AssertionError(op)
        return 200,{"service_response":result}
    f.agent=SimpleNamespace(api_call=api,load_options=lambda:options,read_stored_entries=lambda cfg:{"entry":entry})
    f.sign=sign
    monkeypatch.setattr(maintenance,"candidate",lambda:(manifest,release_pin))
    monkeypatch.setattr(maintenance,"ARCHIVE",archive)
    monkeypatch.setattr(maintenance,"LOCK",tmp_path/"maintenance.lock")
    return f


def apply(f):
    maintenance.apply_window(f.agent,"fixture-token",f.state,f.options,f.journal,f.sign())
    assert maintenance.observe(f.agent,"fixture-token",f.cfg,f.entry,f.state,f.options,f.journal)["application"]==f.ack


def run(f, envelope=None):
    maintenance.run_update(f.agent,"fixture-token",f.cfg,f.entry,f.state,f.options,f.journal,envelope or f.sign("permit"))


def test_signed_window_reaches_real_updater_and_readback_once(tmp_path,monkeypatch):
    f=fixture(tmp_path,monkeypatch);apply(f);run(f)
    row=f.journal.operation(f.state,"22222222-2222-4222-8222-222222222222")
    assert row["status"]=="verified" and row["version_after"]=="1.2.0" and f.effects==1
    assert (f.target.with_name("iconic_home.rollback")/"__init__.py").read_text()=="# original"
    assert (f.target/"__init__.py").read_text()=="# audited candidate\n"
    run(f)
    assert f.effects==1
    edge=maintenance.observe(f.agent,"fixture-token",f.cfg,f.entry,f.state,f.options,f.journal)
    assert edge["execution"]["status"]=="verified" and edge["execution"]["boot_id"]==f.boot


def test_lost_restart_reply_stays_unknown_then_readback_without_second_effect(tmp_path,monkeypatch):
    f=fixture(tmp_path,monkeypatch);apply(f);f.lose=True;run(f)
    row=f.journal.operation(f.state,"22222222-2222-4222-8222-222222222222")
    assert row["status"]=="unknown" and f.effects==1
    assert json.loads((f.target.parent/".iconic_home_update.json").read_text())["state"]=="checking_unknown"
    assert maintenance.disk_version(f.cfg)=="1.2.0"  # No blind rollback after an unknown dispatch.
    run(f)
    assert f.effects==1
    edge=maintenance.observe(f.agent,"fixture-token",f.cfg,f.entry,f.state,f.options,f.journal)
    assert edge["execution"]["status"]=="verified" and f.effects==1


@pytest.mark.parametrize("reason",["manual","local_pause","generation","revoked","release"])
def test_preflight_scope_or_owner_pause_has_zero_stage_effect(tmp_path,monkeypatch,reason):
    f=fixture(tmp_path,monkeypatch);apply(f)
    envelope=f.sign("permit")
    if reason=="manual":f.ready=False
    elif reason=="local_pause":f.options["auto_update"]=False
    elif reason=="generation":
        changed=dict(f.state,generation=99)
        (f.cfg/".storage/proof").write_text(json.dumps({"data":changed}))
    elif reason=="revoked":
        maintenance.apply_window(f.agent,"fixture-token",f.state,f.options,f.journal,
            f.sign(revision=2,enabled=False,issued_at=int(time.time())+1,expires_at=int(time.time())+181))
    else:envelope=f.sign("permit",release_id="f"*64)
    if reason in {"revoked","release"}:
        with pytest.raises(ValueError):run(f,envelope)
    else:run(f,envelope)
    assert f.effects==0 and (f.target/"__init__.py").read_text()=="# original"
    assert not f.target.with_name("iconic_home.rollback").exists()


def test_addon_cannot_ack_native_application_when_its_journal_write_fails(tmp_path,monkeypatch):
    f=fixture(tmp_path,monkeypatch)
    def failed():raise OSError("synthetic fsync failure")
    monkeypatch.setattr(f.journal,"save",failed)
    with pytest.raises(OSError):
        maintenance.apply_window(f.agent,"fixture-token",f.state,f.options,f.journal,f.sign())
    edge=maintenance.observe(f.agent,"fixture-token",f.cfg,f.entry,f.state,f.options,f.journal)
    assert "application" not in edge and f.effects==0


def test_no_local_opt_in_and_no_window_does_not_even_call_ha(tmp_path,monkeypatch):
    f=fixture(tmp_path,monkeypatch);f.options["auto_update"]=False
    edge=maintenance.observe(f.agent,"fixture-token",f.cfg,f.entry,f.state,f.options,f.journal)
    assert edge["ready"] is False and edge["auto_update"] is False and f.calls==[]
