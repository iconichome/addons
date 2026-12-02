"""Pure signed authority for a single component release, shared by HA and the Care worker."""
from __future__ import annotations
import base64
import hashlib
import json
import re
import uuid

PURPOSE = "software_maintenance"
WINDOW_SCHEMA = "home-software-maintenance-window/1"
PERMIT_SCHEMA = "home-software-maintenance-permit/1"
RECOVERY_SCHEMA = "home-software-maintenance-recovery-grant/1"
RECOVERY_PROFILE = "guarded-component-recovery/1"
RECOVERY_CAPABILITY = "maintenance.recovery.v1"
CONFIGURATION_SCOPE = "iconic-home-editor-files/1"
RECOVERY_SECONDS = 600
HEALTH_SECONDS = 120
CACHE_SCHEMA = "home-software-maintenance-cache/1"
STORE_KEY = "software_maintenance_window_v1"
BINDING = ("installation_id", "generation", "selection_revision", "selection_hash")
TARGET = ("window_id", "revision", "release_id", "version", "from_version", "release_key_id")
HEX = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"\d+\.\d+\.\d+\Z")


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def bound(payload: dict, state: dict) -> bool:
    return state.get("pairing_state") == "active" and all(payload.get(k) == state.get(k) for k in BINDING)


def signed(envelope: dict, key: bytes | None, domain: str) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if (not isinstance(envelope, dict) or set(envelope) != {"payload", "key_id", "signature"}
            or not isinstance(key, bytes) or len(key) != 32
            or envelope["key_id"] != hashlib.sha256(key).hexdigest()
            or not isinstance(envelope["payload"], dict)):
        raise ValueError("maintenance_issuer")
    Ed25519PublicKey.from_public_bytes(key).verify(decode(envelope["signature"]),
                                                  domain.encode() + b"\n" + canonical(envelope["payload"]))
    return envelope["payload"]


def common(payload: dict, state: dict, now: float, ttl: int) -> None:
    if not bound(payload, state) or payload.get("purpose") != PURPOSE:
        raise ValueError("maintenance_binding")
    if (type(payload.get("revision")) is not int or payload["revision"] < 1
            or any(type(payload.get(k)) is not int for k in ("generation", "selection_revision", "issued_at", "expires_at"))
            or payload["issued_at"] > now + 2 or payload["expires_at"] <= now
            or not 0 < payload["expires_at"] - payload["issued_at"] <= ttl
            or any(not isinstance(payload.get(k), str) or HEX.fullmatch(payload[k]) is None
                   for k in ("selection_hash", "release_id", "release_key_id"))
            or any(not isinstance(payload.get(k), str) or VERSION.fullmatch(payload[k]) is None
                   for k in ("version", "from_version"))):
        raise ValueError("maintenance_shape")
    if str(uuid.UUID(payload["window_id"])) != payload["window_id"]:
        raise ValueError("maintenance_identity")
    if tuple(map(int, payload["version"].split("."))) <= tuple(map(int, payload["from_version"].split("."))):
        raise ValueError("maintenance_downgrade")


def verify_window(envelope: dict, state: dict, key: bytes | None, now: float, prior: dict | None = None) -> dict:
    p = signed(envelope, key, "helpdraft.iconic-home.software-maintenance-window/1")
    if (set(p) != set(BINDING + TARGET + ("schema", "purpose", "enabled", "not_before", "window_expires_at", "issued_at", "expires_at")) | ({"recovery_profile"} if "recovery_profile" in p else set())
            or p["schema"] != WINDOW_SCHEMA or type(p["enabled"]) is not bool
            or type(p["not_before"]) is not int or type(p["window_expires_at"]) is not int
            or p["window_expires_at"] - p["not_before"] != 900
            or p["window_expires_at"] > now + 86400 + 900
            or p["enabled"] and p["window_expires_at"] <= now):
        raise ValueError("maintenance_shape")
    common(p, state, now, 180)
    if "recovery_profile" in p and p["recovery_profile"] != RECOVERY_PROFILE:
        raise ValueError("maintenance_recovery_profile")
    digest = hashlib.sha256(canonical(p)).hexdigest()
    if isinstance(prior, dict) and prior.get("schema") == CACHE_SCHEMA:
        old = prior.get("payload", {})
        if old.get("installation_id") == p["installation_id"] and old.get("generation") == p["generation"]:
            same_revision = p["revision"] == old.get("revision")
            immutable = TARGET + ("not_before", "window_expires_at", "recovery_profile")
            closing = old.get("enabled") is True and p["enabled"] is False
            if (p["revision"] < old.get("revision", 0)
                    or same_revision and (any(p.get(k) != old.get(k) for k in immutable)
                        or old.get("enabled") is False and p["enabled"] is True
                        or p["issued_at"] < old.get("issued_at", 0)
                        or p["issued_at"] == old.get("issued_at")
                        and prior.get("policy_sha256") != digest and not closing)):
                raise ValueError("maintenance_stale")
            if prior.get("policy_sha256") == digest:
                return prior
    return {"schema": CACHE_SCHEMA, "payload": p, "policy_sha256": digest, "applied_at": int(now)}


def application(cache: dict | None, state: dict) -> dict | None:
    if not isinstance(cache, dict) or cache.get("schema") != CACHE_SCHEMA or not bound(cache.get("payload", {}), state):
        return None
    p = cache["payload"]
    return {"schema": "home-software-maintenance-application/1", "window_id": p["window_id"],
            "revision": p["revision"], "policy_sha256": cache["policy_sha256"], "applied_at": cache["applied_at"]}


def verify_permit(envelope: dict, state: dict, key: bytes | None, cache: dict | None, now: float) -> dict:
    p = signed(envelope, key, "helpdraft.iconic-home.software-maintenance-permit/1")
    if set(p) != set(BINDING + TARGET + ("schema", "purpose", "issued_at", "expires_at")) | ({"recovery"} if "recovery" in p else set()) or p["schema"] != PERMIT_SCHEMA:
        raise ValueError("maintenance_shape")
    common(p, state, now, 30)
    w = cache.get("payload", {}) if isinstance(cache, dict) and cache.get("schema") == CACHE_SCHEMA else {}
    if (not bound(w, state) or w.get("enabled") is not True
            or not w.get("not_before", now + 1) <= now < w.get("window_expires_at", 0)
            or any(p.get(k) != w.get(k) for k in TARGET)
            or p["expires_at"] > w["window_expires_at"]):
        raise ValueError("maintenance_window_closed")
    if w.get("recovery_profile") == RECOVERY_PROFILE:
        verify_recovery(p.get("recovery"), state, key, cache, now, expected=p)
    elif "recovery" in p:
        raise ValueError("maintenance_recovery_unapproved")
    return p


def recovery_identity(envelope: dict, state: dict, key: bytes | None) -> dict:
    """Read signed metadata only. This function never authorizes a restore or restart."""
    p = signed(envelope, key, "helpdraft.iconic-home.software-maintenance-recovery/1")
    fields = BINDING + TARGET + ("schema", "purpose", "profile", "grant_id", "issued_at", "expires_at",
                                "max_recovery_restarts", "health_seconds", "configuration_scope")
    if (set(p) != set(fields) or p.get("schema") != RECOVERY_SCHEMA
            or p.get("profile") != RECOVERY_PROFILE or p.get("configuration_scope") != CONFIGURATION_SCOPE
            or type(p.get("max_recovery_restarts")) is not int or p["max_recovery_restarts"] != 1
            or type(p.get("health_seconds")) is not int or p["health_seconds"] != HEALTH_SECONDS
            or not isinstance(p.get("grant_id"), str) or str(uuid.UUID(p["grant_id"])) != p["grant_id"]):
        raise ValueError("maintenance_recovery_shape")
    if (not bound(p, state) or p.get("purpose") != PURPOSE
            or any(type(p.get(k)) is not int for k in ("revision", "generation", "selection_revision", "issued_at", "expires_at"))
            or p["revision"] < 1 or not 0 < p["expires_at"] - p["issued_at"] <= RECOVERY_SECONDS
            or any(not isinstance(p.get(k), str) or not HEX.fullmatch(p[k]) for k in ("selection_hash", "release_id", "release_key_id"))
            or any(not isinstance(p.get(k), str) or not VERSION.fullmatch(p[k]) for k in ("version", "from_version"))
            or str(uuid.UUID(p["window_id"])) != p["window_id"]
            or tuple(map(int, p["version"].split("."))) <= tuple(map(int, p["from_version"].split(".")))):
        raise ValueError("maintenance_recovery_identity")
    return p


def verify_recovery(envelope: dict, state: dict, key: bytes | None, cache: dict | None,
                    now: float, *, expected: dict | None = None) -> dict:
    """An effect needs the original unexpired grant and the current, unreplaced window."""
    p = recovery_identity(envelope, state, key)
    common(p, state, now, RECOVERY_SECONDS)
    w = cache.get("payload", {}) if isinstance(cache, dict) and cache.get("schema") == CACHE_SCHEMA else {}
    if (not bound(w, state) or w.get("enabled") is not True
            or w.get("recovery_profile") != RECOVERY_PROFILE
            or not w.get("not_before", now + 1) <= now < w.get("window_expires_at", 0)
            or p["expires_at"] > w["window_expires_at"]
            or any(p.get(k) != w.get(k) for k in TARGET)
            or expected is not None and any(p.get(k) != expected.get(k) for k in BINDING + TARGET)):
        raise ValueError("maintenance_recovery_closed")
    return p
