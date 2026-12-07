#!/usr/bin/env python3
"""Iconic Home Care companion for Home Assistant OS.

Collects selected, redacted metadata and uses care_runtime for signed, scoped,
leased repairs with durable receipts. Registry writes and address guessing are
outside the supported care path. Software updates live in care_update.
"""
from __future__ import annotations

import asyncio
try:
    import aiohttp  # type: ignore[import-not-found]
except Exception:
    aiohttp = None  # type: ignore[assignment]
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any
from care_version import ADDON_VERSION

OPTIONS_PATH = Path("/data/options.json")
COOLDOWN_PATH = Path("/data/care_cooldowns.json")
TOPOLOGY_STAMP_PATH = Path("/data/topology_sync_state.json")
TELEMETRY_STAMP_PATH = Path("/data/addon_telemetry_state.json")
COOLDOWN_SECONDS = 900
DISCOVERY_COOLDOWN_SECONDS = 1800
TOPOLOGY_SYNC_INTERVAL_SECONDS = 300
TELEMETRY_PUSH_INTERVAL_SECONDS = 180

TCP_RECONFIGURABLE_BRIDGES: dict[str, int] = {
    "satel_integra": 7094,
    "esphome": 6053,
}

TRANSIENT_LOCAL_DOMAINS: frozenset[str] = frozenset({
    "upnp", "cast", "sonos", "shelly", "hue", "dlna_dmr", "dlna_dms",
    "ipp", "brother", "yeelight", "broadlink", "xiaomi_miio", "wiz",
    "tplink", "wled", "mqtt", "zha", "sonoff", "androidtv_remote",
})

ZERO_CRED_LAN_DOMAINS: frozenset[str] = frozenset({
    "dlna_dmr", "dlna_dms", "upnp", "cast", "ipp", "wled", "wiz", "shelly", "esphome",
})

PIN_OR_BUTTON_GATED_DOMAINS: frozenset[str] = frozenset({
    "androidtv_remote", "apple_tv", "hue", "homekit_controller", "braviatv", "samsungtv", "webostv",
})

CONNECTOR_STATUS_PATH = "/api/home-assistant/v2/connector/status"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64url(value: str) -> bytes:
    pad = "=" * ((4 - (len(value) % 4)) % 4)
    return base64.urlsafe_b64decode(value + pad)


def build_signed_connector_headers(private_key_b64: str, path: str, raw_body: bytes, timestamp: int | None = None) -> dict[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv_bytes = unb64url(private_key_b64)
    key = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    pub_bytes = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_id = hashlib.sha256(pub_bytes).hexdigest()
    ts = int(time.time()) if timestamp is None else int(timestamp)
    nonce = b64url(secrets.token_bytes(16))
    canonical = (
        f"POST\n{path}\n{ts}\n{nonce}\n{hashlib.sha256(raw_body).hexdigest()}"
    ).encode("ascii")
    sig = b64url(key.sign(canonical))
    return {
        "X-HA-Key-Id": key_id,
        "X-HA-Timestamp": str(ts),
        "X-HA-Nonce": nonce,
        "X-HA-Signature": sig,
        "User-Agent": "HomeAssistant/2026.11 aiohttp/3.11",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def find_config_dir() -> Path | None:
    for cand in (Path("/homeassistant"), Path("/config")):
        if cand.is_dir() and (cand / ".storage").is_dir():
            return cand
    return None


def get_supervisor_token() -> str:
    tok = os.environ.get("SUPERVISOR_TOKEN", "").strip()
    if tok:
        return tok
    env_file = Path("/run/s6/container_environment/SUPERVISOR_TOKEN")
    if env_file.is_file():
        return env_file.read_text(encoding="utf-8", errors="ignore").strip()
    return ""


def load_options() -> dict[str, Any]:
    if OPTIONS_PATH.is_file():
        try:
            data = json.loads(OPTIONS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def load_cooldowns() -> dict[str, float]:
    if COOLDOWN_PATH.is_file():
        try:
            data = json.loads(COOLDOWN_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): float(v) for k, v in data.items() if isinstance(v, (int, float))}
        except Exception:
            pass
    return {}


def save_cooldowns(cooldowns: dict[str, float]) -> None:
    now = time.time()
    pruned = {k: v for k, v in cooldowns.items() if now - v < 86400}
    try:
        COOLDOWN_PATH.parent.mkdir(parents=True, exist_ok=True)
        COOLDOWN_PATH.write_text(json.dumps(pruned), encoding="utf-8")
    except Exception:
        pass


def api_call(token: str, method: str, api_path: str, payload: dict[str, Any] | None = None) -> tuple[int, Any]:
    url = f"http://supervisor/core/api/{api_path.lstrip('/')}"
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        try:
            parsed = json.loads(raw) if raw.strip() else {"raw": raw}
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


def read_stored_entries(cfg_dir: Path) -> dict[str, dict[str, Any]]:
    entries_file = cfg_dir / ".storage" / "core.config_entries"
    if not entries_file.is_file():
        return {}
    try:
        doc = json.loads(entries_file.read_text(encoding="utf-8"))
        items = doc.get("data", {}).get("entries", [])
        return {
            str(e["entry_id"]): e
            for e in items
            if isinstance(e, dict) and isinstance(e.get("entry_id"), str)
        }
    except Exception:
        return {}


def ascii_fold(text: str) -> str:
    tr = str.maketrans({
        "ą": "a", "ć": "c", "ę": "e", "ł": "l", "ń": "n",
        "ó": "o", "ś": "s", "ź": "z", "ż": "z",
    })
    return re.sub(r"[^a-z0-9]+", " ", text.lower().translate(tr)).strip()


def extract_broadlink_learned_devices(cfg_dir: Path) -> list[dict[str, Any]]:
    """Extracts ONLY device & command names from `.storage/broadlink_remote_*_codes` (never raw IR/RF codes!)."""
    storage = cfg_dir / ".storage"
    if not storage.is_dir():
        return []
    learned: list[dict[str, Any]] = []
    seen_devs: set[str] = set()
    for p in sorted(storage.glob("broadlink_remote_*_codes")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            data = doc.get("data") if isinstance(doc, dict) else None
            if not isinstance(data, dict):
                continue
            for dev_name, cmds_map in data.items():
                if not isinstance(dev_name, str) or not dev_name.strip():
                    continue
                key = dev_name.strip().lower()
                if key in seen_devs:
                    continue
                seen_devs.add(key)
                cmds = [str(k)[:50] for k in cmds_map.keys()] if isinstance(cmds_map, dict) else []
                learned.append({"device": dev_name.strip()[:80], "commands": cmds[:20]})
        except Exception:
            continue
    return learned


def classify_scripts_from_states_and_yaml(cfg_dir: Path, states: list[dict[str, Any]]) -> list[dict[str, Any]]:
    scripts_yaml_text = ""
    scripts_file = cfg_dir / "scripts.yaml"
    if scripts_file.is_file():
        try:
            scripts_yaml_text = scripts_file.read_text(encoding="utf-8", errors="ignore").lower()
        except Exception:
            scripts_yaml_text = ""

    out: list[dict[str, Any]] = []
    for st in states:
        if not isinstance(st, dict):
            continue
        eid = str(st.get("entity_id") or "")
        if not eid.startswith("script."):
            continue
        attrs = st.get("attributes") if isinstance(st.get("attributes"), dict) else {}
        fname = str(attrs.get("friendly_name") or eid).strip()
        slug = eid.split(".", 1)[1].lower()
        hay = ascii_fold(f"{slug} {fname}")

        # Inspect snippet around script slug in scripts.yaml without exposing secrets
        yaml_hint = ""
        if slug in scripts_yaml_text:
            idx = scripts_yaml_text.find(slug)
            yaml_hint = scripts_yaml_text[idx: idx + 600]

        kind = "general"
        if "remote.send_command" in yaml_hint or "broadlink" in yaml_hint or re.search(r"\b(?:projektor|projector|ekran|screen|garaz)", hay):
            if "1001" not in yaml_hint and "sonoff" not in yaml_hint:
                kind = "broadlink"
        if "sonoff" in yaml_hint or "ewelink" in yaml_hint or re.search(r"switch\.[0-9a-f]{8,}_\d", yaml_hint) or "wjazdow" in hay:
            kind = "ewelink"

        out.append({
            "entity_id": eid[:160],
            "name": fname[:100],
            "kind": kind,
            "target_device": fname[:80],
        })
    return out[:40]


async def sync_ha_topology_and_collect_telemetry(token: str, cfg_dir: Path, do_sync: bool) -> dict[str, Any]:
    do_sync = False  # Approved topology migrations use the reversible journal, never this observer.
    try:
        import aiohttp  # type: ignore[import-not-found]
    except Exception:
        return {}

    now = time.time()
    allow_registry_writes = False
    if allow_registry_writes and TOPOLOGY_STAMP_PATH.is_file():
        try:
            st_doc = json.loads(TOPOLOGY_STAMP_PATH.read_text(encoding="utf-8"))
            if now - float(st_doc.get("last_sync_at") or 0.0) < TOPOLOGY_SYNC_INTERVAL_SECONDS:
                allow_registry_writes = False
        except Exception:
            pass

    changes = 0
    msg_id = 0
    telemetry: dict[str, Any] = {
        "broadlink_remotes": [],
        "ha_scripts": [],
        "addons_and_bridges": [],
        "multi_gang_switches": [],
        "entity_hints": {},
    }

    st_code, raw_states = api_call(token, "GET", "states")
    states_list = raw_states if st_code == 200 and isinstance(raw_states, list) else []
    state_by_eid: dict[str, dict[str, Any]] = {}
    for s in states_list:
        if isinstance(s, dict) and isinstance(s.get("entity_id"), str):
            state_by_eid[s["entity_id"]] = s

    telemetry["ha_scripts"] = classify_scripts_from_states_and_yaml(cfg_dir, states_list)

    # Detect installed ecosystem add-ons from `update.*_update` entities (e.g. `update.ewelink_smart_home_update`)
    for eid, s in state_by_eid.items():
        if eid.startswith("update.") and any(k in eid for k in ("ewelink", "zigbee2mqtt", "mosquitto", "matter", "deconz")):
            attrs = s.get("attributes") if isinstance(s.get("attributes"), dict) else {}
            title = re.sub(r"\s*update\s*$", "", str(attrs.get("friendly_name") or eid), flags=re.I).strip()
            ver = str(attrs.get("installed_version") or "")
            telemetry["addons_and_bridges"].append({
                "slug": eid.split(".", 1)[1][:60],
                "name": title[:80],
                "version": ver[:32],
            })

    learned_broadlink = extract_broadlink_learned_devices(cfg_dir)

    async with aiohttp.ClientSession() as session:
        async with session.ws_connect("ws://supervisor/core/websocket", timeout=15, max_msg_size=16 * 1024 * 1024) as ws:
            hello = await ws.receive_json()
            if hello.get("type") != "auth_required":
                return telemetry
            await ws.send_json({"type": "auth", "access_token": token})
            auth_res = await ws.receive_json()
            if auth_res.get("type") != "auth_ok":
                return telemetry

            async def ws_call(cmd_type: str, **kwargs: Any) -> Any:
                nonlocal msg_id
                msg_id += 1
                req = {"id": msg_id, "type": cmd_type, **kwargs}
                await ws.send_json(req)
                while True:
                    reply = await ws.receive_json()
                    if reply.get("id") == msg_id:
                        return reply.get("result") if reply.get("success") else None

            areas = await ws_call("config/area_registry/list") or []
            floors = await ws_call("config/floor_registry/list") or []
            devices = await ws_call("config/device_registry/list") or []
            entities = await ws_call("config/entity_registry/list") or []

            if not isinstance(areas, list) or not isinstance(entities, list):
                return telemetry

            # Registry names, floors and area assignments are source facts. The care
            # observer never infers and writes household topology from product/name keywords.
            areas_by_id = {a["area_id"]: str(a.get("name") or "") for a in areas
                           if isinstance(a, dict) and isinstance(a.get("area_id"), str)}

            device_by_id: dict[str, dict[str, Any]] = {}
            if isinstance(devices, list):
                for d in devices:
                    if isinstance(d, dict) and isinstance(d.get("id"), str):
                        device_by_id[d["id"]] = d
                        manuf = str(d.get("manufacturer") or "").lower()
                        model = str(d.get("model") or "")
                        if "broadlink" in manuf or "rm4" in model.lower():
                            telemetry["broadlink_remotes"].append({
                                "name": str(d.get("name_by_user") or d.get("name") or "Broadlink")[:80],
                                "model": (model or "RM4")[:60],
                                "area_id": str(d.get("area_id") or "")[:80],
                                "learned_devices": learned_broadlink,
                            })

            if not telemetry["broadlink_remotes"] and learned_broadlink:
                telemetry["broadlink_remotes"].append({
                    "name": "Broadlink RM4",
                    "model": "RM4",
                    "area_id": "",
                    "learned_devices": learned_broadlink,
                })

            controllable_by_dev: dict[str, list[str]] = {}
            hints: dict[str, dict[str, Any]] = {}

            for ent in entities:
                if not isinstance(ent, dict) or ent.get("disabled_by") is not None:
                    continue
                eid = str(ent.get("entity_id") or "")
                if "." not in eid:
                    continue
                domain = eid.split(".", 1)[0]
                dev_id = str(ent.get("device_id") or "")
                dev_obj = device_by_id.get(dev_id, {})
                ent_area = ent.get("area_id") if isinstance(ent.get("area_id"), str) else None
                inherited_area = dev_obj.get("area_id") if isinstance(dev_obj.get("area_id"), str) else None
                effective_area = ent_area or inherited_area or ""

                if domain in ("light", "switch", "cover") and dev_id:
                    controllable_by_dev.setdefault(dev_id, []).append(eid)

                if domain in ("binary_sensor", "sensor", "light", "switch", "cover", "fan", "climate", "media_player"):
                    st_obj = state_by_eid.get(eid, {})
                    st_val = str(st_obj.get("state") or "")
                    st_attrs = st_obj.get("attributes") if isinstance(st_obj.get("attributes"), dict) else {}
                    fname = str(ent.get("name") or st_attrs.get("friendly_name") or ent.get("original_name") or eid).strip()
                    if len(hints) < 400:
                        hints[eid] = {
                            "friendly_name": fname[:120],
                            "area_id": effective_area[:80],
                            "device_id": dev_id[:64],
                            "manufacturer": str(dev_obj.get("manufacturer") or "")[:80],
                            "model": str(dev_obj.get("model") or "")[:120],
                            "available": st_val not in ("unavailable", "unknown", ""),
                        }

            for dev_id, eids in controllable_by_dev.items():
                if len(eids) >= 2:
                    d_obj = device_by_id.get(dev_id, {})
                    telemetry["multi_gang_switches"].append({
                        "device_id": dev_id[:64],
                        "name": str(d_obj.get("name_by_user") or d_obj.get("name") or "")[:80],
                        "model": str(d_obj.get("model") or "")[:80],
                        "area_id": str(d_obj.get("area_id") or "")[:80],
                        "entity_ids": sorted(eids)[:12],
                    })

            telemetry["entity_hints"] = hints

    if allow_registry_writes:
        try:
            TOPOLOGY_STAMP_PATH.parent.mkdir(parents=True, exist_ok=True)
            TOPOLOGY_STAMP_PATH.write_text(json.dumps({"last_sync_at": now, "changes": changes}), encoding="utf-8")
        except Exception:
            pass
    if changes > 0:
        print(f"[Iconic Home Care] Synchronized {changes} HA area/floor item(s).", flush=True)
    return telemetry


async def push_signed_addon_telemetry(token: str, cfg_dir: Path, telemetry: dict[str, Any]) -> int:
    if not telemetry:
        return 0
    try:
        import aiohttp  # type: ignore[import-not-found]
    except Exception:
        return 0
    now = time.time()
    telemetry_hash = hashlib.sha256(json.dumps(telemetry, sort_keys=True).encode("utf-8")).hexdigest()
    if TELEMETRY_STAMP_PATH.is_file():
        try:
            prev = json.loads(TELEMETRY_STAMP_PATH.read_text(encoding="utf-8"))
            if prev.get("hash") == telemetry_hash and now - float(prev.get("pushed_at") or 0.0) < 55.0:
                return 0
        except Exception:
            pass

    print("[Iconic Home Care] Refreshing permitted equipment metadata.", flush=True)

    entries = read_stored_entries(cfg_dir)
    pushed = 0
    async with aiohttp.ClientSession() as session:
        for entry in entries.values():
            if entry.get("domain") != "iconic_home" or entry.get("disabled_by") is not None:
                continue
            edata = entry.get("data") if isinstance(entry.get("data"), dict) else {}
            store_key = edata.get("store_key")
            if not isinstance(store_key, str) or not store_key or "/" in store_key or ".." in store_key:
                continue
            store_path = cfg_dir / ".storage" / store_key
            if not store_path.is_file():
                continue
            try:
                sdoc = json.loads(store_path.read_text(encoding="utf-8"))
                state = sdoc.get("data") if isinstance(sdoc, dict) else None
                if not isinstance(state, dict) or state.get("pairing_state") != "active":
                    continue
                server_url = str(state.get("server_url") or edata.get("server_url") or "").rstrip("/")
                inst_id = state.get("installation_id")
                gen = state.get("generation")
                priv_key = state.get("private_key")
                if not (server_url.startswith("https://") and isinstance(inst_id, str) and isinstance(gen, int) and isinstance(priv_key, str)):
                    continue

                envelope = {
                    "protocol": "ha-addon-telemetry/1",
                    "addon_version": ADDON_VERSION,
                    "supports_permit_join": True,
                    "request_id": str(uuid.uuid4()),
                    "installation_id": inst_id,
                    "generation": gen,
                    "telemetry": __import__("care_runtime").scoped_telemetry(telemetry, state),
                }
                raw_bytes = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
                headers = build_signed_connector_headers(priv_key, CONNECTOR_STATUS_PATH, raw_bytes)
                async with session.post(
                    f"{server_url}{CONNECTOR_STATUS_PATH}",
                    data=raw_bytes,
                    headers=headers,
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    resp_txt = await resp.text()
                    if resp.status == 200:
                        pushed += 1
                        try:
                            rdoc = json.loads(resp_txt)
                        except Exception:
                            rdoc = {}
                        directive = rdoc.get("directive") if isinstance(rdoc, dict) else None
                        if not isinstance(directive, dict) and isinstance(rdoc.get("data"), dict):
                            directive = rdoc["data"].get("directive")
                        # Telemetry is read-only. Only leased ha-care/2 executes a directive.
                    else:
                        print(
                            f"[Iconic Home Care] Telemetry upload HTTP {resp.status} for {inst_id[:8]}…: [details omitted]",
                            flush=True,
                        )
            except Exception as exc:
                print(f"[Iconic Home Care] Telemetry upload unavailable", flush=True)

    if pushed > 0:
        try:
            TELEMETRY_STAMP_PATH.parent.mkdir(parents=True, exist_ok=True)
            TELEMETRY_STAMP_PATH.write_text(json.dumps({"pushed_at": now, "hash": telemetry_hash}), encoding="utf-8")
        except Exception:
            pass
    return pushed


async def poll_fast_directives_once(token: str, cfg_dir: Path, session: Any, watch: dict[str, Any], poll_cache: dict[str, Any] | None = None) -> bool:
    from care_runtime import poll_entries
    return await poll_entries(sys.modules[__name__], token, cfg_dir, session, poll_cache=poll_cache)


async def run_cycle() -> int:
    token = get_supervisor_token()
    cfg_dir = find_config_dir()
    if not token or cfg_dir is None:
        return 0
    try:
        # Discovery observations do not grant writes. Repairs run through policy + journal.
        telemetry = await sync_ha_topology_and_collect_telemetry(token, cfg_dir, False)
        await push_signed_addon_telemetry(token, cfg_dir, telemetry)
    except Exception:
        print("[Iconic Home Care] Equipment observation unavailable.", flush=True)
    return 0


async def run_daemon() -> None:
    try:
        import aiohttp  # type: ignore[import-not-found]
    except Exception:
        await run_cycle()
        return

    watch: dict[str, Any] = {
        "opened_at": 0.0,
        "active_until": 0.0,
        "zha_ok": False,
        "base_all": set(),
        "base_unavail": set(),
        "joined_map": {},
        "dirty_ack": False,
        "ack_directive_id": None,
    }
    last_full_cycle = 0.0
    daemon_started = time.time()
    poll_cache: dict[str, Any] = {}
    consecutive_errors = 0

    async with aiohttp.ClientSession() as session:
        while True:
            now = time.time()
            # Exit cleanly once an hour so run.sh can check install_if_needed()
            if now - daemon_started >= 3600.0 and float(watch.get("active_until") or 0.0) <= now:
                return

            if consecutive_errors == 0 and now - last_full_cycle >= 300.0:
                last_full_cycle = now
                try:
                    await run_cycle()
                except Exception:
                    print("[Iconic Home Care] Cycle unavailable", flush=True)

            token = get_supervisor_token()
            cfg_dir = find_config_dir()
            sleep_for = 15.0
            if token and cfg_dir is not None:
                force_tel = await poll_fast_directives_once(token, cfg_dir, session, watch, poll_cache=poll_cache)
                status = poll_cache.get("last_status")
                if status == 200:
                    consecutive_errors = 0
                    is_busy = bool(poll_cache.get("busy")) or float(watch.get("active_until") or 0.0) > time.time()
                    sleep_for = 2.5 if is_busy else 15.0
                elif status is None:
                    consecutive_errors = 0
                    sleep_for = 30.0
                else:
                    consecutive_errors = min(consecutive_errors + 1, 6)
                    sleep_for = min(300.0, 15.0 * (2 ** (consecutive_errors - 1)))
                if force_tel:
                    try:
                        # Force immediate HA entity refresh & telemetry push when a Zigbee bulb joins!
                        if TELEMETRY_STAMP_PATH.is_file():
                            TELEMETRY_STAMP_PATH.unlink(missing_ok=True)
                        telemetry = await sync_ha_topology_and_collect_telemetry(token, cfg_dir, False)
                        await push_signed_addon_telemetry(token, cfg_dir, telemetry)
                    except Exception:
                        pass

            await asyncio.sleep(sleep_for)


if __name__ == "__main__":
    try:
        if "--daemon" in sys.argv:
            asyncio.run(run_daemon())
        else:
            asyncio.run(run_cycle())
    except Exception as exc:
        print(f"[Iconic Home Care] Worker requires reconciliation", file=sys.stderr, flush=True)
