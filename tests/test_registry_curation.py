"""Trigger: signed registry approval changes scope, or response disappears after native mutation.
Impact: cross-home registry edits, duplicate writes, or claimed persistence without HA evidence.
Boundary: real Ed25519 parser/common durable Care journal; synthetic local API, no network.
"""
import base64
import copy
import hashlib
from pathlib import Path
import sys
import time
import uuid
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_runtime as care
import care_registry as registry
import registry_policy as policy


def setup(tmp_path):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    b64 = lambda v: base64.urlsafe_b64encode(v).decode().rstrip("=")
    now = int(time.time())
    state = {"installation_id": str(uuid.uuid4()), "generation": 2, "selection_revision": 5,
             "selection_hash": "a" * 64, "pairing_state": "active", "selection": [{"entity_id": "light.fixture"}]}
    p = {k: state[k] for k in policy.BINDING}
    p.update(schema=policy.SCHEMA, purpose=policy.PURPOSE, operation_id=str(uuid.uuid4()), preview_id=str(uuid.uuid4()),
             preview_hash="b" * 64, rollback_of=None, issued_at=now, expires_at=now+30,
             changes=[{"entity_id": "light.fixture", "field": "area_id", "before": None, "after": "garage",
                       "dependency_hash": "c" * 64}])
    def sign(value):
        return {"payload": value, "key_id": hashlib.sha256(public).hexdigest(),
                "signature": b64(key.sign(policy.DOMAIN + policy.canonical(value)))}
    directive = {"id": p["operation_id"], "delivery_id": str(uuid.uuid4()), "actions": ["registry_curation"],
                 "permit_join_seconds": 120, "registry_command": sign(p)}
    journal = care.Journal(tmp_path/"journal")
    return state, p, directive, journal, public, b64(public), sign


@pytest.mark.parametrize("kind", ["other_home", "generation", "selection", "target", "purpose", "expired",
                                  "long_lease", "bool_generation", "device_field", "duplicate_field", "signature"])
def test_owner_scope_and_exact_diff_refusal(tmp_path, kind):
    state, p, directive, journal, public, pin, sign = setup(tmp_path)
    bad = copy.deepcopy(p)
    if kind == "other_home": bad["installation_id"] = str(uuid.uuid4())
    elif kind == "generation": bad["generation"] += 1
    elif kind == "selection": bad["selection_hash"] = "e" * 64
    elif kind == "target": bad["changes"][0]["entity_id"] = "light.other"
    elif kind == "purpose": bad["purpose"] = "device_care"
    elif kind == "expired": bad["issued_at"] -= 31; bad["expires_at"] -= 31
    elif kind == "long_lease": bad["expires_at"] += 1
    elif kind == "bool_generation": bad["generation"] = True
    elif kind == "device_field": bad["changes"][0]["field"] = "device_id"
    elif kind == "duplicate_field": bad["changes"].append(copy.deepcopy(bad["changes"][0]))
    envelope = sign(bad)
    if kind == "signature": envelope["payload"]["changes"][0]["after"] = "secret_area"
    with pytest.raises(ValueError):
        policy.verify(envelope, state, public, time.time())


def test_lost_reply_is_unknown_then_read_only_native_reconciliation(tmp_path):
    state, p, d, journal, public, pin, sign = setup(tmp_path)
    record = journal.accept(d, state["installation_id"])
    journal.phase(record, "started")
    calls = []
    persisted = False
    def api(token, method, endpoint, data):
        nonlocal persisted
        calls.append(data["operation"])
        if data["operation"] == "execute":
            persisted = True
            raise TimeoutError("synthetic response dropped")
        assert data["operation"] == "status"
        result = registry.fallback(record, "registry_persisted")
        result["status"], result["evidence_level"] = "verified", "native_registry_persistence"
        for m in result["members"]: m["status"] = "verified"
        return 200, {"service_response": {"result": result}}
    registry.execute(d, state, pin, True, lambda: True, api, "synthetic-token", journal, record)
    assert persisted and record["state"] == "unknown"
    recovered = care.Journal(journal.path)
    prior = recovered.accept({**d, "delivery_id": str(uuid.uuid4())}, state["installation_id"])
    assert prior["state"] != "received"  # Actual common worker's only dispatch admission.
    registry.reconcile(api, "synthetic-token", state, recovered)
    assert prior["state"] == "verified" and calls == ["execute", "status"]
    assert recovered.data["outbox"][recovered.outbox_key(prior)]["registry_result"]["evidence_level"] == "native_registry_persistence"
    with pytest.raises(ValueError, match="directive_changed"):
        changed = copy.deepcopy(p); changed["changes"][0]["after"] = "different"
        recovered.accept({**d, "registry_command": sign(changed)}, state["installation_id"])


def test_same_operation_renewed_signature_and_local_pause(tmp_path):
    state, p, d, journal, public, pin, sign = setup(tmp_path)
    record = journal.accept(d, state["installation_id"])
    renewal = copy.deepcopy(p); renewal["issued_at"] += 1; renewal["expires_at"] += 1
    assert journal.accept({**d, "registry_command": sign(renewal)}, state["installation_id"]) is record
    journal.phase(record, "started")
    def forbidden(*args): raise AssertionError("local pause reached HA")
    registry.execute(d, state, pin, False, lambda: True, forbidden, "", journal, record)
    assert record["state"] == "failed" and record["registry_result"]["code"] == "registry_scope_changed"


def test_reconcile_does_not_cross_repair_generation(tmp_path):
    state, p, d, journal, public, pin, sign = setup(tmp_path)
    record = journal.accept(d, state["installation_id"]); journal.phase(record, "started")
    def forbidden(*args): raise AssertionError("old generation reached native service")
    registry.reconcile(forbidden, "", {**state, "generation": 3}, journal)
    assert record["state"] == "started"


def test_outbox_is_bound_to_consent_not_only_installation(tmp_path):
    state, p, d, journal, public, pin, sign = setup(tmp_path)
    row = journal.accept(d, state["installation_id"])
    journal.phase(row, "started")
    restored = care.Journal(journal.path)
    assert restored.pending_for(state)["id"] == row["id"]
    for field, value in (("generation", 3), ("selection_revision", 6), ("selection_hash", "f"*64),
                         ("installation_id", str(uuid.uuid4()))):
        changed = {**state, field: value}
        assert restored.pending_for(changed) is None
    changed = copy.deepcopy(p); changed["generation"] = 3
    with pytest.raises(ValueError, match="directive_scope_changed"):
        restored.accept({**d, "registry_command": sign(changed)}, state["installation_id"])
    # Old unbound evidence is retained locally, never signed under a new consent.
    restored.data["operations"][restored.outbox_key(row)].pop("binding")
    restored.data["operations"][restored.outbox_key(row)].pop("registry_command")
    assert restored.pending_for(state) is None
