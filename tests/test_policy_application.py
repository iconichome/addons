"""Standing care revocation must be durable and ACKed without a repair effect."""
from __future__ import annotations

import base64
import hashlib
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_runtime as care
import care_version
import delegation_policy


def fixture():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    def sign(payload, domain=delegation_policy.DOMAIN):
        return {"payload": payload, "key_id": hashlib.sha256(public).hexdigest(),
                "signature": b64(key.sign(domain + care.canonical(payload)))}
    now = int(time.time())
    state = {"installation_id": "home-one", "generation": 1, "selection_revision": 1,
             "selection_hash": "a" * 64, "selection": [{"entity_id": "light.one"}]}
    binding = {k: state[k] for k in ("installation_id", "generation", "selection_revision", "selection_hash")}
    revoked = {"schema": "home-delegation-policy/1", **binding, "purpose": "device_care",
               "version": 2, "enabled": False, "permission_expires_at": 0, "entity_ids": [],
               "capabilities": [], "issued_at": now, "expires_at": now + 180}
    return sign, public, b64(public), now, state, revoked


def test_applied_care_revoke_survives_restart_blocks_old_lease_and_cannot_roll_back(tmp_path):
    sign, public, pinned, now, state, revoked = fixture()
    journal = care.Journal(tmp_path / "care.json")
    record = delegation_policy.verify(sign(revoked), state, public, "device_care", now)
    assert delegation_policy.ack(journal.applied_policy(state), state, "device_care") is None
    journal.apply_policy(state, record)
    restored = care.Journal(tmp_path / "care.json")
    applied = restored.applied_policy(state)
    assert delegation_policy.ack(applied, state, "device_care")["version"] == 2
    assert applied["payload"]["enabled"] is False
    old = {**revoked, "version": 1, "enabled": True, "permission_expires_at": now + 3600,
           "entity_ids": ["light.one"], "capabilities": ["reload_integrations"]}
    with pytest.raises(ValueError, match="superseded"):
        delegation_policy.verify(sign(old), state, public, "device_care", now, applied)
    wrong = {**revoked, "purpose": "light_comfort"}
    with pytest.raises(ValueError):
        delegation_policy.verify(sign(wrong), state, public, "device_care", now, applied)
    directive = {"id": "already-leased", "actions": ["reload_integrations"]}
    old_lease = {"schema": "ha-care-policy/2", **{k: state[k] for k in (
        "installation_id", "generation", "selection_revision", "selection_hash")},
        "directive_id": directive["id"], "autonomy_mode": "concierge", "issued_at": now, "expires_at": now + 30,
        "writes_enabled": True, "entity_ids": ["light.one"], "actions": directive["actions"], "delegation_version": 1}
    with pytest.raises(ValueError, match="revoked"):
        care.verify_policy(sign(old_lease, b"helpdraft.iconic-home.care-policy/2\n"),
                           pinned, state, directive, True, now, applied)


def test_failed_care_policy_journal_cannot_produce_signed_application_ack(tmp_path, monkeypatch):
    sign, public, _, now, state, revoked = fixture()
    journal = care.Journal(tmp_path / "care.json")
    record = delegation_policy.verify(sign(revoked), state, public, "device_care", now)
    def fail():
        raise OSError("synthetic disk unavailable")
    monkeypatch.setattr(journal, "save", fail)
    with pytest.raises(OSError):
        journal.apply_policy(state, record)
    assert journal.applied_policy(state) is None
    assert delegation_policy.ack(journal.applied_policy(state), state, "device_care") is None
    assert care.Journal(tmp_path / "care.json").applied_policy(state) is None


def test_care_poll_signs_application_ack_only_after_durable_apply_and_no_directive(tmp_path, monkeypatch):
    import asyncio
    import json
    from types import SimpleNamespace
    from cryptography.hazmat.primitives.serialization import PrivateFormat, NoEncryption
    import care_agent

    sign, public, pinned, now, state, revoked = fixture()
    connector = Ed25519PrivateKey.generate()
    connector_public = connector.public_key()
    connector_key = connector_public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    state.update(pairing_state="active", server_url="https://home.example.test",
                 key_id=hashlib.sha256(connector_key).hexdigest(),
                 private_key=b64(connector.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())))
    state["policy_trust"] = {"schema": "home-policy-trust/1", "installation_id": state["installation_id"],
        "generation": state["generation"], "connector_key_id": state["key_id"], "issuer_origin": state["server_url"],
        "public_key": pinned, "key_id": hashlib.sha256(public).hexdigest(), "enrolled_at": now}
    storage = tmp_path / ".storage"
    storage.mkdir()
    (storage / "synthetic-entry").write_text(json.dumps({"data": state}))
    entry = {"entry_id": "entry-one", "domain": "iconic_home", "disabled_by": None,
             "data": {"store_key": "synthetic-entry"}, "options": {"writes_enabled": True}}
    journal_class = care.Journal
    journal_path = tmp_path / "care.json"
    monkeypatch.setattr(care, "Journal", lambda: journal_class(journal_path))
    metadata_reads = []
    def no_api(*args):
        if args == ("synthetic-token", "GET", "config/config_entries/entry"):
            metadata_reads.append(args)
            return 200, []  # Read-only commissioning capability inspection is not an effect.
        if args in [("synthetic-token", "GET", path) for path in (
                "states/sun.sun", "states/weather.forecast_home", "states/weather.home")]:
            return 404, {}  # No local environment entities in this fixture.
        pytest.fail("policy application must not perform a home action")
    agent = SimpleNamespace(api_call=no_api, load_options=lambda: {"auto_heal_bridges": True},
        read_stored_entries=lambda _: {"entry-one": entry},
        build_signed_connector_headers=care_agent.build_signed_connector_headers,
        CONNECTOR_STATUS_PATH=care_agent.CONNECTOR_STATUS_PATH,
        aiohttp=SimpleNamespace(ClientTimeout=lambda **kwargs: kwargs))
    sent = []
    class Response:
        status = 200
        def __init__(self, value):
            self.value = value
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
        async def json(self, **kwargs):
            return self.value
    class Session:
        def post(self, url, *, data, headers, **kwargs):
            packet = json.loads(data)
            assert packet["addon_version"] == care_version.ADDON_VERSION
            signature_input = (f"POST\n{agent.CONNECTOR_STATUS_PATH}\n{headers['X-HA-Timestamp']}\n"
                               f"{headers['X-HA-Nonce']}\n{hashlib.sha256(data).hexdigest()}").encode()
            connector_public.verify(care.decode(headers["X-HA-Signature"]), signature_input)
            if sent:
                assert journal_class(journal_path).applied_policy(state) is not None
                assert packet["policy_ack"]["version"] == 2
            else:
                assert "policy_ack" not in packet
            sent.append(packet)
            return Response({"request_id": packet["request_id"], "directive": None,
                             "delegation_policy": sign(revoked) if len(sent) == 1 else None})
    asyncio.run(care.poll_entries(agent, "synthetic-token", tmp_path, Session()))
    asyncio.run(care.poll_entries(agent, "synthetic-token", tmp_path, Session()))
    assert len(metadata_reads) == 2
    assert len(sent) == 2 and sent[1]["policy_ack"]["purpose"] == "device_care"
    assert sent[1]["policy_ack"]["policy_sha256"] == journal_class(journal_path).applied_policy(state)["policy_sha256"]
