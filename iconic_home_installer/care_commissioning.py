"""One reported ZHA coordinator, one bounded owner-approved join window.

Only new light metadata is observed. No entity is selected, renamed, assigned,
reset or actuated here. HA registry identity is reported identity, not a radio
challenge or proof that the owner recognizes the physical lamp.
"""
from __future__ import annotations
import asyncio
import hashlib
import json
import re
import time
from pathlib import Path

SCHEMA = "home-device-commissioning-edge/1"
SESSION_SCHEMA = "home-device-commissioning-session/1"
CAPABILITY = "permit_join.zha.v1"
DURATION = 120
RETENTION = 1800
COLOR_MODES = ("onoff", "brightness", "color_temp", "hs", "xy", "rgb", "rgbw", "rgbww", "white")
BINDING = ("installation_id", "generation", "selection_revision", "selection_hash")
IEEE = re.compile(r"^(?:[0-9a-f]{2}:){7}[0-9a-f]{2}$")
LIGHT = re.compile(r"^light\.[a-z0-9_]+$")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def registry(cfg: Path, name: str, key: str) -> list:
    rows = json.loads((cfg / ".storage" / name).read_text())["data"][key]
    if not isinstance(rows, list) or len(rows) > 5000 or any(not isinstance(x, dict) for x in rows):
        raise ValueError("registry_unavailable")
    return rows


def ieee(device: dict) -> str | None:
    ids = {x[1].lower() for x in device.get("identifiers", [])
           if isinstance(x, list) and len(x) == 2 and x[0] == "zha"
           and isinstance(x[1], str) and IEEE.fullmatch(x[1].lower())}
    return next(iter(ids)) if len(ids) == 1 else None



def belongs_to_entry(device: dict, entry_id: str) -> bool:
    """Normalize native HA 2026.11 storage and the older compatibility shape."""
    if "config_entry_id" in device:
        owner = device["config_entry_id"]
        legacy = device.get("config_entries", [owner])
        return isinstance(owner, str) and owner == entry_id and legacy == [owner]
    legacy = device.get("config_entries")
    return isinstance(legacy, list) and all(isinstance(x, str) for x in legacy) and entry_id in legacy


def coordinator_from_native_devices(rows) -> dict | None:
    """The active flag is produced by ZHA's live gateway, never inferred from names or roots."""
    if not isinstance(rows, list) or len(rows) > 5000 or any(not isinstance(x, dict) for x in rows):
        return None
    active = [x for x in rows if x.get("active_coordinator") is True]
    if len(active) != 1:
        return None
    row = active[0]
    ident, device_id = row.get("ieee"), row.get("device_reg_id")
    if (not isinstance(ident, str) or not IEEE.fullmatch(ident.lower())
            or not isinstance(device_id, str) or not 1 <= len(device_id) <= 128
            or type(row.get("nwk")) is not int or row["nwk"] != 0):
        return None
    return {"ieee": ident.lower(), "device_reg_id": device_id, "active_coordinator": True, "nwk": 0}


async def read_zha_devices(token: str, session=None) -> list | None:
    """One fixed, read-only native WS command. No network settings, keys or radio commands."""
    async def read(client):
        try:
            async with asyncio.timeout(6):
                async with client.ws_connect("ws://supervisor/core/websocket",
                        headers={"Authorization": "Bearer " + token}, max_msg_size=4 * 1024 * 1024) as ws:
                    hello = await ws.receive_json()
                    if not isinstance(hello, dict) or hello.get("type") != "auth_required":return None
                    await ws.send_json({"type": "auth", "access_token": token})
                    auth = await ws.receive_json()
                    if not isinstance(auth, dict) or auth.get("type") != "auth_ok":return None
                    await ws.send_json({"id": 1, "type": "zha/devices"})
                    reply = await ws.receive_json()
                    if (not isinstance(reply, dict) or reply.get("type") != "result"
                            or reply.get("id") != 1 or reply.get("success") is not True):return None
                    result = reply.get("result")
                    return result if isinstance(result, list) else None
        except Exception:
            return None  # Redacted unsupported read; never log auth or device response data.
    if not isinstance(token, str) or not token:return None
    if session is not None:return await read(session)
    try:
        import aiohttp
    except ImportError:
        return None
    async with aiohttp.ClientSession() as client:
        return await read(client)


async def read_coordinator(token: str, session=None) -> dict | None:
    return coordinator_from_native_devices(await read_zha_devices(token, session=session))


def target(cfg: Path, entries: list, state: dict, require_anchor: bool = True, coordinator=None) -> tuple[dict | None, str]:
    if not isinstance(entries, list):
        return None, "coordinator_unavailable"
    loaded = [x for x in entries if isinstance(x, dict) and x.get("domain") == "zha"
              and x.get("state") == "loaded" and not x.get("disabled_by")]
    if len(loaded) != 1 or not isinstance(loaded[0].get("entry_id"), str):
        return None, "single_loaded_zha_required"
    entry_id = loaded[0]["entry_id"]
    try:
        devices = registry(cfg, "core.device_registry", "devices")
        entities = registry(cfg, "core.entity_registry", "entities")
    except (OSError, ValueError, KeyError, TypeError):
        return None, "coordinator_identity_unavailable"
    live = coordinator_from_native_devices([coordinator])
    if live is None:
        return None, "coordinator_identity_unavailable"
    roots = [x for x in devices if belongs_to_entry(x, entry_id) and not x.get("disabled_by")
             and x.get("id") == live["device_reg_id"] and ieee(x) == live["ieee"]]
    if len(roots) != 1:
        return None, "coordinator_identity_unavailable"
    root = roots[0]
    selected = {x.get("entity_id") for x in state.get("selection", []) if isinstance(x, dict)}
    linked = {x.get("id") for x in devices if x.get("via_device_id") == root["id"]}
    linked.add(root["id"])
    if require_anchor and not any(x.get("entity_id") in selected and x.get("config_entry_id") == entry_id
               and x.get("device_id") in linked for x in entities):
        return None, "selected_network_anchor_required"
    value = {"protocol": "zha", "entry_id": entry_id, "device_id": root["id"], "ieee": ieee(root)}
    value["reference"] = hashlib.sha256(canonical(value)).hexdigest()
    return value, "ready"


def valid_target(value) -> bool:
    if not isinstance(value, dict) or set(value) != {"protocol", "entry_id", "device_id", "ieee", "reference"}:
        return False
    if value["protocol"] != "zha" or any(not isinstance(value[k], str) or not 1 <= len(value[k]) <= 128
                                           for k in ("entry_id", "device_id")) or not isinstance(value["ieee"], str) or not IEEE.fullmatch(value["ieee"]):
        return False
    return value["reference"] == hashlib.sha256(canonical({k: value[k] for k in ("protocol", "entry_id", "device_id", "ieee")})).hexdigest()


def policy_matches(directive: dict, policy: dict) -> bool:
    return (directive.get("actions") == ["permit_join"]
            and policy.get("observation_scope") == "new_zha_light_metadata"
            and type(policy.get("observation_until")) is int
            and policy.get("issued_at", 0) <= policy["observation_until"] <= policy.get("issued_at", 0) + RETENTION
            and policy["observation_until"] >= policy.get("expires_at", 0) + DURATION
            and directive.get("permit_join_seconds") == DURATION
            and policy.get("permit_join_seconds") == DURATION
            and valid_target(directive.get("permit_join_target"))
            and policy.get("permit_join_target") == directive["permit_join_target"])


def new_lights(cfg: Path, session: dict) -> list:
    devices = registry(cfg, "core.device_registry", "devices")
    entities = registry(cfg, "core.entity_registry", "entities")
    old = set(session["baseline_device_ids"])
    t = session["target"]
    by_device = {}
    for entity in entities:
        by_device.setdefault(entity.get("device_id"), []).append(entity)
    out = []
    for device in devices:
        ident = ieee(device)
        if (device.get("disabled_by") or device.get("id") in old or device.get("via_device_id") != t["device_id"]
                or not belongs_to_entry(device, t["entry_id"]) or ident is None):
            continue
        lights = []
        for entity in by_device.get(device.get("id"), []):
            if (entity.get("device_id") != device.get("id") or entity.get("config_entry_id") != t["entry_id"]
                    or entity.get("disabled_by") or not LIGHT.fullmatch(str(entity.get("entity_id", "")))):
                continue
            caps = entity.get("capabilities")
            modes = caps.get("supported_color_modes", []) if isinstance(caps, dict) else []
            modes = sorted({x for x in modes if isinstance(x, str) and x in
                            {"onoff", "brightness", "color_temp", "hs", "xy", "rgb", "rgbw", "rgbww", "white"}}) if isinstance(modes, list) else []
            lights.append({"entity_id": entity["entity_id"],
                           "name": str(entity.get("name") or entity.get("original_name") or entity["entity_id"])[:100],
                           "color_mode_mask": sum(1 << COLOR_MODES.index(mode) for mode in modes), "capability_evidence": "native_entity_registry"})
        if not lights:
            continue
        if len(lights) > 8:
            continue  # Do not silently widen or truncate a device's entity scope.
        out.append({"device_reference": hashlib.sha256(canonical([t["reference"], device["id"], ident])).hexdigest(),
                    "ieee": ident, "manufacturer": str(device.get("manufacturer") or "")[:80],
                    "model": str(device.get("model") or "")[:80], "identity_evidence": "native_device_registry",
                    "entities": sorted(lights, key=lambda x: x["entity_id"])})
        if len(out) > 16:
            raise ValueError("commissioning_candidates_over_limit")
    return sorted(out, key=lambda x: x["device_reference"])


async def open_window(directive, policy, state, cfg, token, api, journal, current):
    refused = lambda code: {"action": "permit_join", "state": "unsupported", "code": code}
    if not policy_matches(directive, policy):
        return refused("targeted_pairing_required")
    code, entries = await asyncio.to_thread(api, token, "GET", "config/config_entries/entry")
    native = await read_coordinator(token) if code == 200 else None
    observed, reason = target(cfg, entries, state, coordinator=native) if code == 200 else (None, "coordinator_unavailable")
    if observed != directive["permit_join_target"]:
        return refused(reason if observed is None else "coordinator_changed")
    if not current() or int(time.time()) >= policy["expires_at"]:
        return {"action": "permit_join", "state": "failed", "code": "local_policy_denied"}
    prior = journal.data["pairing"].get(state["installation_id"])
    if prior and prior.get("phase", prior.get("state")) not in {"closed", "failed"}:
        return refused("pairing_closure_pending")
    devices = registry(cfg, "core.device_registry", "devices")
    now = int(time.time())
    session = {"schema": SESSION_SCHEMA, "id": directive["id"], **{k: state[k] for k in BINDING}, "target": observed,
               "opened_at": now, "active_until": now + DURATION, "retain_until": policy["observation_until"], "phase": "requested",
               "evidence": "bounded_request", "baseline_device_ids": [x["id"] for x in devices if isinstance(x.get("id"), str)],
               "candidates": []}
    journal.data["pairing"][state["installation_id"]] = session
    journal.save()  # The closure obligation precedes the only possible opening effect.
    if not current() or int(time.time()) >= policy["expires_at"]:
        session["phase"] = "failed";journal.save()
        return {"action": "permit_join", "state": "failed", "code": "local_policy_denied"}
    code, _ = await asyncio.to_thread(api, token, "POST", "services/zha/permit", {"duration": DURATION, "ieee": observed["ieee"]})
    session["request_accepted"] = code in (200, 201)
    if not session["request_accepted"]:
        session["phase"] = "closure_unconfirmed"  # Never infer no effect from an ambiguous failure.
    journal.save()
    return {"action": "permit_join", "state": "unknown", "code": "pairing_requested" if session["request_accepted"] else "pairing_unconfirmed"}


def discard_metadata(session):
    session.pop("baseline_device_ids", None)
    session.pop("observation_code", None)
    session["candidates"] = []
    session["metadata_discarded"] = True


def observe_session(journal, cfg, state, current):
    """Only a currently authorized, exact local binding can observe unselected metadata."""
    row = journal.data["pairing"].get(state.get("installation_id"))
    now = int(time.time())
    if (not isinstance(row, dict) or row.get("metadata_discarded") or not valid_target(row.get("target"))
            or row.get("phase") in {"closed", "failed"} or now > row["active_until"] + 60
            or now >= row["retain_until"] or any(row.get(k) != state.get(k) for k in BINDING) or not current()):
        return
    try:
        candidates = new_lights(cfg, row)
        if not current():
            discard_metadata(row);journal.save();return
        row["candidates"] = candidates;row.pop("observation_code", None)
    except (OSError, ValueError, TypeError, KeyError):
        row["observation_code"] = "candidate_observation_unavailable"
    journal.save()


async def close_windows(journal, token, api, cfg, current=None):
    """Closure and retention only: this path cannot collect any new candidate metadata."""
    for session in journal.data["pairing"].values():
        if session.get("schema") != SESSION_SCHEMA:
            continue  # Legacy windows keep their original, separate narrowing closer.
        now = int(time.time())
        expired = now >= session.get("retain_until", now)
        revoked = current is not None and not current(session)
        if expired or revoked:
            discard_metadata(session)
            if session.get("phase") in {"closed", "failed"} and expired:
                if isinstance(session.get("target"), dict):session["target_reference"] = session["target"].get("reference")
                session.pop("target", None)
            journal.save()
        if not valid_target(session.get("target")) or session.get("phase") in {"closed", "failed"}:
            continue
        if now < session["active_until"] and not revoked:
            continue
        code, entries = await asyncio.to_thread(api, token, "GET", "config/config_entries/entry")
        native = await read_coordinator(token) if code == 200 else None
        observed, _ = target(cfg, entries, {}, require_anchor=False, coordinator=native) if code == 200 else (None, None)
        if observed != session["target"]:
            session["phase"] = "closure_unconfirmed";journal.save();continue
        # Closing only narrows access. Never renew a request after restart or timeout.
        code, _ = await asyncio.to_thread(api, token, "POST", "services/zha/permit",
                                         {"duration": 0, "ieee": session["target"]["ieee"]})
        session["phase"] = "closed" if code in (200, 201) else "closure_unconfirmed"
        session["evidence"] = "local_revocation" if revoked else "bounded_expiry"
        session["closed_at"] = int(time.time()) if session["phase"] == "closed" else None
        if expired and session["phase"] == "closed":
            session["target_reference"] = session["target"]["reference"];session.pop("target", None)
        journal.save()


def edge(cfg, entries, state, journal, coordinator=None):
    chosen, reason = target(cfg, entries, state, coordinator=coordinator)
    row = journal.data["pairing"].get(state["installation_id"])
    session = None
    if isinstance(row, dict) and valid_target(row.get("target")) and row.get("generation") == state.get("generation"):
        keys = ("id", "generation", "selection_revision", "selection_hash", "target", "opened_at", "active_until", "retain_until", "phase", "evidence", "closed_at", "candidates", "observation_code", "request_accepted")
        session = {k: row[k] for k in keys if k in row}
    return {"schema": SCHEMA, "observed_at": int(time.time()), "supported": chosen is not None,
            "code": reason, "target": chosen, "session": session}
