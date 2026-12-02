"""Exact, one-use owner approval for selected entity overrides. No registry discovery writes."""
from __future__ import annotations
import base64
import hashlib
import json
import re
import uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA = "home-registry-command/1"
PURPOSE = "registry_curation"
DOMAIN = b"helpdraft.iconic-home.registry-command/1\n"
BINDING = ("installation_id", "generation", "selection_revision", "selection_hash")
STATES = {"queued", "received", "started", "applied_pending_persistence", "verified", "partial", "conflict", "failed", "unknown"}
FIELDS = {"name", "area_id"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def is_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def changes(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 40:
        raise ValueError("registry_invalid")
    seen, entities = set(), set()
    for row in value:
        if not isinstance(row, dict) or set(row) != {"entity_id", "field", "before", "after", "dependency_hash"}:
            raise ValueError("registry_invalid")
        entity, field = row["entity_id"], row["field"]
        if not isinstance(entity, str) or re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+", entity) is None or len(entity) > 255:
            raise ValueError("registry_invalid")
        if field not in FIELDS or (entity, field) in seen or row["before"] == row["after"]:
            raise ValueError("registry_invalid")
        if not isinstance(row["dependency_hash"], str) or re.fullmatch(r"[a-f0-9]{64}", row["dependency_hash"]) is None:
            raise ValueError("registry_invalid")
        for key in ("before", "after"):
            v = row[key]
            if v is not None and (not isinstance(v, str) or not v or len(v) > (120 if field == "name" else 128)
                                  or any(ord(c) < 32 for c in v)):
                raise ValueError("registry_invalid")
        seen.add((entity, field))
        entities.add(entity)
    if len(entities) > 20:
        raise ValueError("registry_invalid")
    return value


def verify(envelope, state, public_key, now):
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature", "key_id"} or public_key is None:
        raise ValueError("registry_untrusted")
    if len(public_key) != 32 or envelope["key_id"] != hashlib.sha256(public_key).hexdigest():
        raise ValueError("registry_untrusted")
    p = envelope["payload"]
    required = {"schema", "purpose", *BINDING, "operation_id", "preview_id", "preview_hash", "rollback_of",
                "changes", "issued_at", "expires_at"}
    if not isinstance(p, dict) or set(p) != required or p["schema"] != SCHEMA or p["purpose"] != PURPOSE:
        raise ValueError("registry_invalid")
    if any(p[k] != state.get(k) for k in BINDING) or state.get("pairing_state") != "active":
        raise ValueError("registry_scope_changed")
    if any(type(p[k]) is not int or p[k] < 1 for k in ("generation", "selection_revision", "issued_at", "expires_at")):
        raise ValueError("registry_invalid")
    if p["issued_at"] > now + 2 or p["expires_at"] <= now or p["expires_at"] > p["issued_at"] + 30:
        raise ValueError("registry_expired")
    if any(not is_uuid(p[k]) for k in ("operation_id", "preview_id")) or p["rollback_of"] is not None and not is_uuid(p["rollback_of"]):
        raise ValueError("registry_invalid")
    if not isinstance(p["preview_hash"], str) or re.fullmatch(r"[a-f0-9]{64}", p["preview_hash"]) is None:
        raise ValueError("registry_invalid")
    changes(p["changes"])
    selected = {r["entity_id"] for r in state.get("selection", []) if isinstance(r, dict) and isinstance(r.get("entity_id"), str)}
    if not {r["entity_id"] for r in p["changes"]}.issubset(selected):
        raise ValueError("registry_scope_changed")
    try:
        signature = base64.b64decode(envelope["signature"] + "=" * (-len(envelope["signature"]) % 4), altchars=b"-_", validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + canonical(p))
    except Exception as exc:
        raise ValueError("registry_untrusted") from exc
    return p


def immutable(p):
    return digest({k: p[k] for k in p if k not in ("issued_at", "expires_at")})
