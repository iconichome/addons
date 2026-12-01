#!/usr/bin/env python3
"""Iconic Home HAOS Care, Deep Ecosystem Discovery & Topology Agent v1.4.0 (Supervisor Add-on).

Operates strictly inside the official Home Assistant Supervisor Add-on container
(outside HACS, leaving `iconic_home` v1.1.0 untouched and never mutating `device_class`
on paired entities so `snapshot.py` maintains 100% compatibility):

1. LAN Bridge Auto-Healing (`auto_heal_bridges`):
   - Detects moved DHCP IPv4 addresses for local TCP bridges (`satel_integra` 7094, `esphome` 6053)
     and updates them cleanly via HA's official `SOURCE_RECONFIGURE` flow.
   - Gently reloads stalled local integrations (`broadlink`, `sonoff`, `zha`, `mqtt`, `cast`, `shelly`, etc.).
2. Zero-Credential LAN Auto-Onboarding (`auto_discover_lan`):
   - Auto-completes zero-PIN local confirmation flows (`data_schema == []`) while calmly logging
     PIN/button-gated flows (`androidtv_remote`, `apple_tv`, `hue`, `homekit_controller`).
3. Safe HA Area & Floor Topology Sync (`auto_sync_topology`):
   - Harmonizes inconsistent sibling room names in HA's Area Registry, bootstraps floors when missing,
     and assigns high-confidence `area_id` onto unassigned entities WITHOUT mutating `device_class`.
4. Signed Deep Ecosystem & Sub-Device Telemetry (`ha-addon-telemetry/1`):
   - Inspects Broadlink learned IR/RF targets (`.storage/broadlink_remote_*_codes` + `scripts.yaml` — names only,
     never raw IR/RF codes), eWeLink / Sonoff add-ons & relay scripts, multi-gang wall switches (`TS0002`, etc.),
     and live `friendly_name` hints (e.g. `Projektor`), posting an Ed25519-signed telemetry envelope to Iconic Home.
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


def read_legacy_satel_yaml_code(cfg_dir: Path) -> str | None:
    yaml_file = cfg_dir / "configuration.yaml"
    if not yaml_file.is_file():
        return None
    try:
        lines = yaml_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return None
    in_satel = False
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            in_satel = stripped.startswith("satel_integra:")
            continue
        if in_satel:
            m = re.match(r"^\s+code:\s*['\"]?([0-9]{4,16})['\"]?\s*(?:#.*)?$", line)
            if m:
                return m.group(1)
    return None


async def tcp_open(host: str, port: int, timeout: float = 1.2) -> bool:
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def scan_subnet_for_single_port(old_ip: str, port: int) -> list[str]:
    try:
        addr = ipaddress.ip_address(old_ip)
    except ValueError:
        return []
    if not isinstance(addr, ipaddress.IPv4Address) or not addr.is_private:
        return []
    prefix = ".".join(old_ip.split(".")[:3])
    sem = asyncio.Semaphore(48)
    found: list[str] = []

    async def probe(last_octet: int) -> None:
        cand = f"{prefix}.{last_octet}"
        async with sem:
            if await tcp_open(cand, port, timeout=1.0):
                found.append(cand)

    await asyncio.gather(*(probe(i) for i in range(1, 255)))
    return sorted(found)


def maybe_migrate_satel_code(token: str, cfg_dir: Path, entry_id: str, stored_entry: dict[str, Any]) -> None:
    opts = stored_entry.get("options") if isinstance(stored_entry.get("options"), dict) else {}
    if opts.get("code"):
        return
    yaml_code = read_legacy_satel_yaml_code(cfg_dir)
    if not yaml_code:
        return
    st1, f1 = api_call(token, "POST", "config/config_entries/options/flow", {"handler": entry_id})
    flow_id = f1.get("flow_id") if isinstance(f1, dict) else None
    if st1 in (200, 201) and isinstance(flow_id, str) and flow_id:
        st2, _ = api_call(token, "POST", f"config/config_entries/options/flow/{flow_id}", {"code": yaml_code})
        if st2 in (200, 201):
            print(f"[Iconic Home Care] Migrated legacy Satel Integra code option for entry {entry_id}.", flush=True)


async def heal_bridges_once(token: str, cfg_dir: Path, cooldowns: dict[str, float]) -> int:
    try:
        status, live_entries = api_call(token, "GET", "config/config_entries/entry")
    except Exception:
        return 0
    if status != 200 or not isinstance(live_entries, list):
        return 0

    stored_by_id = read_stored_entries(cfg_dir)
    now = time.time()
    actions_taken = 0

    for item in live_entries:
        if not isinstance(item, dict):
            continue
        entry_id = str(item.get("entry_id") or "")
        domain = str(item.get("domain") or "")
        state = str(item.get("state") or "")
        disabled_by = item.get("disabled_by")
        reason = str(item.get("reason") or "").lower()

        if not entry_id or not domain or disabled_by is not None:
            continue
        if state not in ("setup_error", "setup_retry"):
            continue
        if "reauth" in reason:
            continue
        if now - cooldowns.get(entry_id, 0.0) < COOLDOWN_SECONDS:
            continue

        if domain in TCP_RECONFIGURABLE_BRIDGES and item.get("supports_reconfigure", True):
            stored = stored_by_id.get(entry_id, {})
            sdata = stored.get("data") if isinstance(stored.get("data"), dict) else {}
            host = str(sdata.get("host") or "").strip()
            default_port = TCP_RECONFIGURABLE_BRIDGES[domain]
            try:
                port = int(sdata.get("port") or default_port)
            except (TypeError, ValueError):
                port = default_port

            if host and await tcp_open(host, port, timeout=2.0):
                cooldowns[entry_id] = now
                st_rel, _ = api_call(token, "POST", f"config/config_entries/entry/{entry_id}/reload", {})
                print(
                    f"[Iconic Home Care] Host {host}:{port} for {domain} is reachable; triggered reload (HTTP {st_rel}).",
                    flush=True,
                )
                actions_taken += 1
                continue

            if host:
                matches = await scan_subnet_for_single_port(host, port)
                if len(matches) == 1 and matches[0] != host:
                    new_ip = matches[0]
                    cooldowns[entry_id] = now
                    if domain == "satel_integra":
                        maybe_migrate_satel_code(token, cfg_dir, entry_id, stored)
                    st_start, flow_start = api_call(
                        token,
                        "POST",
                        "config/config_entries/flow",
                        {"handler": domain, "entry_id": entry_id},
                    )
                    flow_id = flow_start.get("flow_id") if isinstance(flow_start, dict) else None
                    if st_start in (200, 201) and isinstance(flow_id, str) and flow_id:
                        form_payload: dict[str, Any] = {"host": new_ip, "port": port}
                        enc_key = sdata.get("encryption_key")
                        if isinstance(enc_key, str) and enc_key.strip():
                            form_payload["encryption_key"] = enc_key
                        st_sub, flow_res = api_call(
                            token,
                            "POST",
                            f"config/config_entries/flow/{flow_id}",
                            form_payload,
                        )
                        res_type = flow_res.get("type") if isinstance(flow_res, dict) else None
                        res_reason = flow_res.get("reason") if isinstance(flow_res, dict) else None
                        print(
                            f"[Iconic Home Care] Reconfigured {domain} ({entry_id}) from dead {host}:{port} "
                            f"to live {new_ip}:{port} -> HTTP {st_sub} ({res_type}/{res_reason}).",
                            flush=True,
                        )
                        actions_taken += 1
                        continue
                elif len(matches) > 1:
                    print(
                        f"[Iconic Home Care] Skipped {domain} auto-reconfigure: multiple hosts ({len(matches)}) open on port {port}.",
                        flush=True,
                    )
                    cooldowns[entry_id] = now
                    continue

        if domain in TRANSIENT_LOCAL_DOMAINS:
            cooldowns[entry_id] = now
            st_rel, _ = api_call(token, "POST", f"config/config_entries/entry/{entry_id}/reload", {})
            print(
                f"[Iconic Home Care] Reloaded failed local integration {domain} ({entry_id}, state={state}) -> HTTP {st_rel}.",
                flush=True,
            )
            actions_taken += 1

    return actions_taken


def discover_lan_flows_once(token: str, cooldowns: dict[str, float]) -> int:
    """Auto-completes safe zero-credential LAN discoveries; logs PIN/button-gated flows calmly."""
    try:
        st, flows = api_call(token, "GET", "config/config_entries/flow")
    except Exception:
        return 0
    if st != 200 or not isinstance(flows, list):
        return 0

    now = time.time()
    onboarded = 0
    for f in flows:
        if not isinstance(f, dict):
            continue
        flow_id = str(f.get("flow_id") or "")
        handler = str(f.get("handler") or "").lower()
        ctx = f.get("context") if isinstance(f.get("context"), dict) else {}
        source = str(ctx.get("source") or "").lower()
        if not flow_id or not handler:
            continue
        if source not in ("zeroconf", "ssdp", "dhcp", "bluetooth", "usb", "homekit"):
            continue

        key = f"flow:{flow_id}"
        if now - cooldowns.get(key, 0.0) < DISCOVERY_COOLDOWN_SECONDS:
            continue

        if handler in PIN_OR_BUTTON_GATED_DOMAINS or source == "homekit":
            cooldowns[key] = now
            title_placeholders = ctx.get("title_placeholders") if isinstance(ctx.get("title_placeholders"), dict) else {}
            dev_name = str(title_placeholders.get("name") or handler)
            print(
                f"[Iconic Home Care] LAN discovery noted: {handler} ({dev_name}, via {source}) — requires one-time PIN/button confirmation.",
                flush=True,
            )
            continue

        if handler not in ZERO_CRED_LAN_DOMAINS:
            continue

        cooldowns[key] = now
        st_step, step_doc = api_call(token, "GET", f"config/config_entries/flow/{flow_id}")
        if st_step != 200 or not isinstance(step_doc, dict):
            continue
        if step_doc.get("type") != "form":
            continue
        schema = step_doc.get("data_schema")
        if isinstance(schema, list) and len(schema) == 0:
            st_sub, sub_doc = api_call(token, "POST", f"config/config_entries/flow/{flow_id}", {})
            res_type = sub_doc.get("type") if isinstance(sub_doc, dict) else None
            if st_sub in (200, 201) and res_type == "create_entry":
                print(
                    f"[Iconic Home Care] Auto-onboarded zero-credential LAN device: {handler} (flow {flow_id}).",
                    flush=True,
                )
                onboarded += 1

    return onboarded


# ---------------------------------------------------------------------------
# Universal Semantic Registry & Deep Ecosystem Telemetry
# ---------------------------------------------------------------------------

def ascii_fold(text: str) -> str:
    tr = str.maketrans({
        "ą": "a", "ć": "c", "ę": "e", "ł": "l", "ń": "n",
        "ó": "o", "ś": "s", "ź": "z", "ż": "z",
    })
    return re.sub(r"[^a-z0-9]+", " ", text.lower().translate(tr)).strip()


def infer_floor_level_for_area(area_name: str) -> int:
    hay = ascii_fold(area_name)
    if re.search(r"\b(?:strych|poddasz|antresol|attic|loft)", hay):
        return 2
    if re.search(r"\b(?:pietr|upstairs|sypialn|bedroom|master|chlopc|dziewczyn|dziec|boys|girls|kids|pralni|laundry|garderob)", hay) and "parter" not in hay:
        return 1
    return 0


def match_high_confidence_area_id(
    entity_id: str,
    domain: str,
    raw_name: str,
    areas_by_id: dict[str, str],
) -> str | None:
    """Matches unassigned entities to an existing HA area ONLY when high-confidence (skips hypotheses)."""
    hay = ascii_fold(f"{raw_name} {entity_id.replace('.', ' ').replace('_', ' ')}")

    if re.search(r"\b(?:kominek|komink|fireplace|hearth)", hay) and not re.search(r"\b(?:salon|living)", hay):
        return None
    if re.search(r"(?:\bgaz\b|\bgazu\b|\bmetan\b|\blpg\b|\bgas\b)", hay) and not re.search(r"\b(?:kuchn|kotlown|garaz|salon|kitchen|boiler|garage)", hay):
        return None
    if re.search(r"\blazienk", hay) and not re.search(r"\b(?:parter|pietr)", hay):
        bath_areas = [aid for aid, aname in areas_by_id.items() if "lazienk" in ascii_fold(aname)]
        if len(bath_areas) >= 2:
            return None

    folded_areas = {aid: ascii_fold(aname) for aid, aname in areas_by_id.items()}

    def find_area(*stems: str) -> str | None:
        for aid, faname in folded_areas.items():
            for st in stems:
                if st in faname:
                    return aid
        return None

    rules: list[tuple[str, tuple[str, ...]]] = [
        (r"\b(?:dziewczyn|girls|neon rope|govee ceiling)", ("dziewczyn", "girls")),
        (r"\b(?:chlopc|boys|borysek|wiktorek|terrarium)", ("chlopc", "boys")),
        (r"\b(?:biur|gabinet|office|study)", ("biur", "gabinet", "office")),
        (r"\b(?:sypialn|bedroom|master|lozk)", ("sypialn", "bedroom")),
        (r"\b(?:kuchn|kitchen|wyciag|okap\b|indukcj|zmywark|piekarnik|ekspres|range hood|cooktop|dishwasher)", ("kuchn", "kitchen")),
        (r"\b(?:pralni|laundry|pralk|suszark)", ("pralni", "laundry")),
        (r"\b(?:strych|poddasz|antresol|attic|loft)", ("strych", "poddasz", "attic")),
        (r"\b(?:ogrod|taras|garden|patio|nawadnian|zraszacz)", ("ogrod", "taras", "garden")),
        (r"\b(?:garaz|garage|bram[ayie]?\b|furtk|gate\b)", ("garaz", "garage")),
        (r"(?:\bpg\b|\bpom gospodarcze|\bgospodarcz)", ("kotlown", "gospodarcz", "utility")),
        (r"\b(?:salon|living\b)", ("salon", "living")),
        (r"\b(?:wiatrolap|przedpokoj|hol\b|hallway)", ("wiatrolap", "przedpokoj", "hol", "hall")),
    ]
    for pat, stems in rules:
        if re.search(pat, hay):
            matched = find_area(*stems)
            if matched is not None:
                return matched
    return None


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
    try:
        import aiohttp  # type: ignore[import-not-found]
    except Exception:
        return {}

    now = time.time()
    allow_registry_writes = do_sync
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

            has_pokoj_prefix = any(
                isinstance(a, dict) and str(a.get("name") or "").lower().startswith(("pokój ", "pokoj "))
                for a in areas
            )
            areas_by_id: dict[str, str] = {}
            for area in areas:
                if not isinstance(area, dict) or not isinstance(area.get("area_id"), str):
                    continue
                aid = area["area_id"]
                aname = str(area.get("name") or "").strip()
                low = aname.lower()
                new_name: str | None = None
                if has_pokoj_prefix and low in ("chłopcy", "chlopcy"):
                    new_name = "Pokój chłopców"
                elif has_pokoj_prefix and low == "dziewczynki":
                    new_name = "Pokój dziewczynek"
                elif low in ("pom. gospodarcze", "pom gospodarcze", "pg"):
                    new_name = "Pomieszczenie gospodarcze"

                if allow_registry_writes and new_name and new_name != aname:
                    upd = await ws_call("config/area_registry/update", area_id=aid, name=new_name)
                    if upd is not None:
                        aname = new_name
                        changes += 1
                areas_by_id[aid] = aname

            if allow_registry_writes and isinstance(floors, list) and len(floors) == 0 and len(areas_by_id) >= 3:
                is_polish = any(
                    any(tok in ascii_fold(nm) for tok in ("salon", "kuchnia", "sypialnia", "lazienka", "garaz", "chlopc", "strych"))
                    for nm in areas_by_id.values()
                )
                needed_levels = {infer_floor_level_for_area(nm) for nm in areas_by_id.values()}
                level_labels = (
                    {0: "Parter", 1: "Piętro", 2: "Poddasze"}
                    if is_polish
                    else {0: "Ground floor", 1: "First floor", 2: "Attic"}
                )
                floor_ids_by_level: dict[int, str] = {}
                for lvl in sorted(needed_levels):
                    created = await ws_call("config/floor_registry/create", name=level_labels[lvl], level=lvl)
                    if isinstance(created, dict) and isinstance(created.get("floor_id"), str):
                        floor_ids_by_level[lvl] = created["floor_id"]
                        changes += 1
                for area in areas:
                    if not isinstance(area, dict) or area.get("floor_id") is not None:
                        continue
                    aid = str(area.get("area_id") or "")
                    if aid in areas_by_id:
                        lvl = infer_floor_level_for_area(areas_by_id[aid])
                        fid = floor_ids_by_level.get(lvl)
                        if fid:
                            await ws_call("config/area_registry/update", area_id=aid, floor_id=fid)
                            changes += 1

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

                    # IMPORTANT: Never mutate `device_class` in HA entity_registry so `snapshot.py` in iconic_home 1.1.0 stays 100% happy!
                    if allow_registry_writes and ent_area is None and inherited_area is None:
                        matched_area = match_high_confidence_area_id(eid, domain, fname, areas_by_id)
                        if matched_area is not None:
                            res = await ws_call("config/entity_registry/update", entity_id=eid, area_id=matched_area)
                            if res is not None:
                                changes += 1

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

    bl_summary = [
        f"{ld.get('device')}({','.join(ld.get('commands') or [])})"
        for br in (telemetry.get("broadlink_remotes") or [])
        for ld in (br.get("learned_devices") or [])
    ]
    print(
        f"[Iconic Home Care] Ecosystem scan: broadlink_targets={bl_summary}, scripts={len(telemetry.get('ha_scripts') or [])}, multi_gang={len(telemetry.get('multi_gang_switches') or [])}",
        flush=True,
    )

    entries = read_stored_entries(cfg_dir)
    pushed = 0
    async with aiohttp.ClientSession() as session:
        for entry in entries.values():
            if entry.get("domain") != "iconic_home" or entry.get("disabled_by") is not None:
                continue
            edata = entry.get("data") if isinstance(entry.get("data"), dict) else {}
            store_key = edata.get("store_key")
            if not isinstance(store_key, str) or not store_key:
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
                if not (server_url and isinstance(inst_id, str) and isinstance(gen, int) and isinstance(priv_key, str)):
                    continue

                envelope = {
                    "protocol": "ha-addon-telemetry/1",
                    "addon_version": "1.6.1",
                    "supports_permit_join": True,
                    "request_id": str(uuid.uuid4()),
                    "installation_id": inst_id,
                    "generation": gen,
                    "telemetry": telemetry,
                }
                raw_bytes = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
                headers = build_signed_connector_headers(priv_key, CONNECTOR_STATUS_PATH, raw_bytes)
                async with session.post(
                    f"{server_url}{CONNECTOR_STATUS_PATH}",
                    data=raw_bytes,
                    headers=headers,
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
                        if isinstance(directive, dict) and directive.get("permit_join") is True:
                            dur = max(60, min(254, int(directive.get("permit_join_seconds") or 240)))
                            execute_permit_join_on_ha(token, dur)
                    else:
                        print(
                            f"[Iconic Home Care] Telemetry upload HTTP {resp.status} for {inst_id[:8]}…: {resp_txt[:160]}",
                            flush=True,
                        )
            except Exception as exc:
                print(f"[Iconic Home Care] Telemetry upload notice: {exc}", flush=True)

    if pushed > 0:
        try:
            TELEMETRY_STAMP_PATH.parent.mkdir(parents=True, exist_ok=True)
            TELEMETRY_STAMP_PATH.write_text(json.dumps({"pushed_at": now, "hash": telemetry_hash}), encoding="utf-8")
        except Exception:
            pass
    return pushed


def snapshot_ha_lights(token: str) -> tuple[set[str], set[str], dict[str, dict[str, str]]]:
    all_ids: set[str] = set()
    unavail_ids: set[str] = set()
    meta: dict[str, dict[str, str]] = {}
    try:
        st, states = api_call(token, "GET", "states")
        if st == 200 and isinstance(states, list):
            for item in states:
                if not isinstance(item, dict):
                    continue
                eid = str(item.get("entity_id") or "")
                if not eid.startswith("light."):
                    continue
                sval = str(item.get("state") or "").lower()
                attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
                fn = str(attrs.get("friendly_name") or eid)[:100]
                all_ids.add(eid)
                if sval in ("unavailable", "unknown", ""):
                    unavail_ids.add(eid)
                meta[eid] = {"state": sval, "name": fn}
    except Exception:
        pass
    return all_ids, unavail_ids, meta


def execute_permit_join_on_ha(token: str, duration: int) -> bool:
    dur = max(60, min(254, int(duration or 240)))
    zha_ok = False
    try:
        st_zha, _ = api_call(token, "POST", "services/zha/permit", {"duration": dur})
        zha_ok = st_zha in (200, 201)
    except Exception:
        zha_ok = False

    # Also open Zigbee2MQTT permit_join ONLY if Z2M bridge is currently online
    try:
        st_sw, sw_state = api_call(token, "GET", "states/switch.zigbee2mqtt_bridge_permit_join")
        if st_sw == 200 and isinstance(sw_state, dict) and str(sw_state.get("state") or "") not in ("unavailable", "unknown"):
            api_call(token, "POST", "services/switch/turn_on", {"entity_id": "switch.zigbee2mqtt_bridge_permit_join"})
            api_call(token, "POST", "services/mqtt/publish", {
                "topic": "zigbee2mqtt/bridge/request/permit_join",
                "payload": json.dumps({"value": True, "time": dur}),
            })
            zha_ok = True
    except Exception:
        pass

    print(f"[Iconic Home Care] Executed Zigbee permit_join ({dur}s) -> zha_ok={zha_ok}.", flush=True)
    return zha_ok


async def poll_fast_directives_once(
    token: str,
    cfg_dir: Path,
    session: Any,
    watch: dict[str, Any],
) -> bool:
    now = time.time()
    triggered_telemetry_refresh = False

    # If inside an active pairing window, check local HA /api/states for newly joined or newly awakened lights!
    if float(watch.get("active_until") or 0.0) > now:
        cur_all, _cur_unavail, cur_meta = snapshot_ha_lights(token)
        base_all: set[str] = watch.get("base_all") or set()
        base_unavail: set[str] = watch.get("base_unavail") or set()
        joined_map: dict[str, dict[str, Any]] = watch.get("joined_map") or {}

        for eid in cur_all:
            info = cur_meta.get(eid, {})
            sval = info.get("state", "unavailable")
            if sval in ("unavailable", "unknown", ""):
                continue
            is_brand_new = eid not in base_all
            is_reawakened = eid in base_unavail
            if (is_brand_new or is_reawakened) and eid not in joined_map:
                joined_map[eid] = {
                    "entity_id": eid,
                    "name": info.get("name") or eid,
                    "state": sval,
                    "reawakened": is_reawakened,
                    "detected_at": int(now),
                }
                print(
                    f"[Iconic Home Care] Zigbee light joined/awakened: {eid} ({info.get('name')}, state={sval}, reawakened={is_reawakened})!",
                    flush=True,
                )
                watch["dirty_ack"] = True
                triggered_telemetry_refresh = True
        watch["joined_map"] = joined_map

    entries = read_stored_entries(cfg_dir)
    for entry in entries.values():
        if entry.get("domain") != "iconic_home" or entry.get("disabled_by") is not None:
            continue
        edata = entry.get("data") if isinstance(entry.get("data"), dict) else {}
        store_key = edata.get("store_key")
        if not isinstance(store_key, str) or not store_key:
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
            if not (server_url and isinstance(inst_id, str) and isinstance(gen, int) and isinstance(priv_key, str)):
                continue

            pj_status = None
            if float(watch.get("active_until") or 0.0) > now or watch.get("dirty_ack"):
                pj_status = {
                    "opened_at": int(watch.get("opened_at") or now),
                    "active_until": int(watch.get("active_until") or 0),
                    "zha_ok": bool(watch.get("zha_ok", False)),
                    "joined_lights": list((watch.get("joined_map") or {}).values())[:16],
                }

            envelope: dict[str, Any] = {
                "protocol": "ha-addon-directive-poll/1",
                "addon_version": "1.6.1",
                "supports_permit_join": True,
                "request_id": str(uuid.uuid4()),
                "installation_id": inst_id,
                "generation": gen,
            }
            if pj_status is not None:
                envelope["permit_join_status"] = pj_status
            if watch.get("ack_directive_id"):
                envelope["ack_directive_id"] = str(watch["ack_directive_id"])

            raw_bytes = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
            headers = build_signed_connector_headers(priv_key, CONNECTOR_STATUS_PATH, raw_bytes)
            async with session.post(
                f"{server_url}{CONNECTOR_STATUS_PATH}",
                data=raw_bytes,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=8),
            ) as resp:
                resp_txt = await resp.text()
                watch["dirty_ack"] = False
                watch["ack_directive_id"] = None
                if resp.status == 200:
                    rdoc = json.loads(resp_txt) if resp_txt else {}
                    directive = rdoc.get("directive") if isinstance(rdoc, dict) else None
                    if not isinstance(directive, dict) and isinstance(rdoc.get("data"), dict):
                        directive = rdoc["data"].get("directive")
                    if isinstance(directive, dict) and directive.get("permit_join") is True:
                        dur = max(60, min(254, int(directive.get("permit_join_seconds") or 240)))
                        base_all, base_unavail, _ = snapshot_ha_lights(token)
                        zha_ok = execute_permit_join_on_ha(token, dur)
                        opened_ts = time.time()
                        watch["opened_at"] = opened_ts
                        watch["active_until"] = opened_ts + dur
                        watch["zha_ok"] = zha_ok
                        watch["base_all"] = base_all
                        watch["base_unavail"] = base_unavail
                        watch["joined_map"] = {}
                        watch["ack_directive_id"] = str(directive.get("id") or "")
                        watch["dirty_ack"] = True
                        # Immediately confirm back to Hub so UI turns green in < 1s!
                        ack_env = {
                            "protocol": "ha-addon-directive-poll/1",
                            "addon_version": "1.6.1",
                            "supports_permit_join": True,
                            "request_id": str(uuid.uuid4()),
                            "installation_id": inst_id,
                            "generation": gen,
                            "ack_directive_id": watch["ack_directive_id"],
                            "permit_join_status": {
                                "opened_at": int(opened_ts),
                                "active_until": int(opened_ts + dur),
                                "zha_ok": zha_ok,
                                "joined_lights": [],
                            },
                        }
                        ack_bytes = json.dumps(ack_env, separators=(",", ":")).encode("utf-8")
                        ack_headers = build_signed_connector_headers(priv_key, CONNECTOR_STATUS_PATH, ack_bytes)
                        async with session.post(
                            f"{server_url}{CONNECTOR_STATUS_PATH}",
                            data=ack_bytes,
                            headers=ack_headers,
                            timeout=aiohttp.ClientTimeout(total=8),
                        ) as _ack_resp:
                            await _ack_resp.read()
                        watch["dirty_ack"] = False
                        watch["ack_directive_id"] = None
        except Exception as exc:
            print(f"[Iconic Home Care] Fast directive channel notice: {exc}", flush=True)

    return triggered_telemetry_refresh


async def run_cycle() -> int:
    opts = load_options()
    token = get_supervisor_token()
    cfg_dir = find_config_dir()
    if not token or cfg_dir is None:
        return 0

    cooldowns = load_cooldowns()
    total = 0

    if opts.get("auto_heal_bridges", True) is not False:
        total += await heal_bridges_once(token, cfg_dir, cooldowns)

    if opts.get("auto_discover_lan", True) is not False:
        total += discover_lan_flows_once(token, cooldowns)

    save_cooldowns(cooldowns)

    try:
        do_sync = opts.get("auto_sync_topology", True) is not False
        telemetry = await sync_ha_topology_and_collect_telemetry(token, cfg_dir, do_sync)
        await push_signed_addon_telemetry(token, cfg_dir, telemetry)
    except Exception as exc:
        print(f"[Iconic Home Care] Topology/telemetry notice: {exc}", flush=True)

    return total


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

    async with aiohttp.ClientSession() as session:
        while True:
            now = time.time()
            # Exit cleanly once an hour so run.sh can check install_if_needed()
            if now - daemon_started >= 3600.0 and float(watch.get("active_until") or 0.0) <= now:
                return

            if now - last_full_cycle >= 60.0:
                last_full_cycle = now
                try:
                    await run_cycle()
                except Exception as exc:
                    print(f"[Iconic Home Care] Cycle notice: {exc}", flush=True)

            token = get_supervisor_token()
            cfg_dir = find_config_dir()
            if token and cfg_dir is not None:
                force_tel = await poll_fast_directives_once(token, cfg_dir, session, watch)
                if force_tel:
                    try:
                        # Force immediate HA entity refresh & telemetry push when a Zigbee bulb joins!
                        if TELEMETRY_STAMP_PATH.is_file():
                            TELEMETRY_STAMP_PATH.unlink(missing_ok=True)
                        telemetry = await sync_ha_topology_and_collect_telemetry(token, cfg_dir, False)
                        await push_signed_addon_telemetry(token, cfg_dir, telemetry)
                    except Exception:
                        pass

            await asyncio.sleep(2.5)


if __name__ == "__main__":
    try:
        if "--daemon" in sys.argv:
            asyncio.run(run_daemon())
        else:
            asyncio.run(run_cycle())
    except Exception as exc:
        print(f"[Iconic Home Care] Warning: {exc}", file=sys.stderr, flush=True)
