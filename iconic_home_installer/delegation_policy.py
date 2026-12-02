"""Signed standing-policy application, separate from physical command receipts.

This pure module is also copied into the add-on package by build_release.py.
Persist the returned cache before advertising its ACK. A stored revocation
does not expire into permission: only a newly signed policy/command can advance
the version, and an older command can never undo an applied revocation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"helpdraft.iconic-home.delegation-policy/1\n"
_FIELDS = {"schema", "installation_id", "generation", "selection_revision", "selection_hash",
           "purpose", "version", "enabled", "permission_expires_at", "entity_ids", "capabilities", "issued_at", "expires_at"}
_CAPABILITIES = {"light_comfort": {"light.turn_on", "light.turn_off"}, "device_care": {"reload_integrations"}}


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def decode(value, size):
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6:
        raise ValueError("policy application invalid")
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(raw) != size:
        raise ValueError("policy application invalid")
    return raw


def verify(envelope: object, state: Mapping, key: bytes | None, purpose: str,
           now: float, current: dict | None = None) -> dict:
    if key is None or purpose not in _CAPABILITIES or not isinstance(envelope, dict) or set(envelope) != {"payload", "signature", "key_id"}:
        raise ValueError("policy application unavailable")
    p = envelope["payload"]
    if not isinstance(p, dict) or set(p) != _FIELDS or p.get("schema") != "home-delegation-policy/1":
        raise ValueError("policy application invalid")
    if envelope["key_id"] != hashlib.sha256(key).hexdigest():
        raise ValueError("policy application issuer mismatch")
    raw = canonical(p)
    Ed25519PublicKey.from_public_bytes(key).verify(decode(envelope["signature"], 64), DOMAIN + raw)
    for field in ("installation_id", "generation", "selection_revision", "selection_hash"):
        if p[field] != state.get(field):
            raise ValueError("policy application binding changed")
    if (p["purpose"] != purpose or type(p["version"]) is not int or p["version"] < 1
            or type(p["enabled"]) is not bool or type(p["permission_expires_at"]) is not int
            or type(p["issued_at"]) is not int or type(p["expires_at"]) is not int
            or not p["issued_at"] <= now < p["expires_at"]
            or not 0 < p["expires_at"] - p["issued_at"] <= 180
            or not isinstance(p["entity_ids"], list) or len(p["entity_ids"]) > 500
            or any(not isinstance(e, str) for e in p["entity_ids"])
            or p["entity_ids"] != sorted(set(p["entity_ids"]))
            or not isinstance(p["capabilities"], list) or any(not isinstance(c, str) for c in p["capabilities"])):
        raise ValueError("policy application invalid")
    selected = {row["entity_id"] for row in state.get("selection", []) if isinstance(row, dict) and isinstance(row.get("entity_id"), str)}
    if p["enabled"]:
        if (not now < p["permission_expires_at"] <= now + 2592000 or not p["entity_ids"] or set(p["entity_ids"]) - selected
                or set(p["capabilities"]) != _CAPABILITIES[purpose]
                or len(p["capabilities"]) != len(_CAPABILITIES[purpose])
                or (purpose == "light_comfort" and any(not e.startswith("light.") for e in p["entity_ids"]))):
            raise ValueError("policy application scope denied")
    elif p["permission_expires_at"] != 0 or p["entity_ids"] or p["capabilities"]:
        raise ValueError("revocation contains capabilities")
    digest = hashlib.sha256(raw).hexdigest()
    prior = current.get("payload") if isinstance(current, dict) else None
    if isinstance(prior, dict) and prior.get("generation") == p["generation"]:
        if prior["version"] > p["version"] or (prior["version"] == p["version"] and prior["issued_at"] > p["issued_at"]):
            raise ValueError("policy application superseded")
        if (prior["version"] == p["version"] and prior["issued_at"] == p["issued_at"]
                and current.get("policy_sha256") != digest):
            raise ValueError("policy application ambiguous")
    return {"schema": "home-policy-cache/1", "payload": dict(p), "policy_sha256": digest, "applied_at": int(now)}


def ack(record: object, state: Mapping, purpose: str) -> dict | None:
    if not isinstance(record, dict) or record.get("schema") != "home-policy-cache/1":
        return None
    p = record.get("payload")
    if not isinstance(p, dict) or p.get("purpose") != purpose:
        return None
    if any(p.get(field) != state.get(field) for field in ("installation_id", "generation", "selection_revision", "selection_hash")):
        return None
    return {"schema": "home-policy-application/1", "purpose": purpose, "version": p["version"],
            "policy_sha256": record["policy_sha256"], "applied_at": record["applied_at"]}


def assert_not_revoked(record: object, state: Mapping, purpose: str, version: int,
                       entity_ids: list[str], capabilities: list[str]) -> None:
    if not isinstance(record, dict) or record.get("schema") != "home-policy-cache/1":
        return
    p = record.get("payload")
    if (not isinstance(p, dict) or p.get("purpose") != purpose
            or p.get("installation_id") != state.get("installation_id") or p.get("generation") != state.get("generation")):
        return
    if (p["version"] > version or (p["version"] == version
            and (not p["enabled"] or time.time() >= p["permission_expires_at"] or set(entity_ids) - set(p["entity_ids"]) or set(capabilities) - set(p["capabilities"])))):
        raise ValueError("delegation policy revoked")
