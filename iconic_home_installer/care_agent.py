#!/usr/bin/env python3
"""Iconic Home HAOS Care, Topology & LAN Discovery Agent v1.3.0 (Supervisor Add-on).

Operates strictly inside the official Home Assistant Supervisor Add-on container
(outside HACS, leaving `iconic_home` v1.1.0 untouched) using Home Assistant's official
Supervisor REST & WebSocket APIs (`http://supervisor/core/api/...`, `ws://supervisor/core/websocket`):

1. LAN Bridge Auto-Healing (`auto_heal_bridges`):
   - Detects moved DHCP IPv4 addresses for local TCP bridges (`satel_integra` 7094, `esphome` 6053)
     and updates them cleanly via HA's official `SOURCE_RECONFIGURE` flow.
   - Gently reloads stalled local integrations (`broadlink`, `sonoff`, `zha`, `mqtt`, `cast`, `shelly`, etc.).
2. Zero-Credential LAN Auto-Onboarding (`auto_discover_lan`):
   - Inspects pending HA network discovery flows (`zeroconf`, `ssdp`, `dhcp`, `bluetooth`, `usb`).
   - Automatically completes zero-PIN, zero-credential local confirmation flows (`dlna_dmr`, `upnp`,
     `cast`, `wled`, `wiz`, open `shelly`/`esphome` with empty `data_schema`) while calmly logging
     PIN/button-gated flows (`androidtv_remote`, `apple_tv`, `hue`, `homekit_controller`) without
     triggering unsolicited TV PIN popups.
3. Universal Semantic Registry & Topology Sync (`auto_sync_topology`):
   - Harmonizes inconsistent sibling room names in HA's Area Registry (e.g. "Chłopcy" + "Pokój dziewczynek"
     -> "Pokój chłopców" + "Pokój dziewczynek"; "Pom. gospodarcze" -> "Pomieszczenie gospodarcze").
   - Bootstraps multi-floor structure (`Parter`, `Piętro`, `Poddasze` / `Ground floor`, `First floor`, `Attic`)
     when HA has >=3 areas and 0 floors.
   - Corrects misclassified alarm `binary_sensor` `device_class` values (`window`, `door`, `garage_door`,
     `opening`, `smoke`, `carbon_monoxide`, `gas`, `moisture`) when raw integrations default everything to `motion`.
   - Assigns high-confidence `area_id` onto unassigned entities while leaving convention-based hypotheses
     (e.g. fireplace smoke/CO, roomless gas sensor, multi-bathroom ambiguity) for 1-click user confirmation
     in Iconic Home.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

OPTIONS_PATH = Path("/data/options.json")
COOLDOWN_PATH = Path("/data/care_cooldowns.json")
TOPOLOGY_STAMP_PATH = Path("/data/topology_sync_state.json")
COOLDOWN_SECONDS = 900
DISCOVERY_COOLDOWN_SECONDS = 1800
TOPOLOGY_SYNC_INTERVAL_SECONDS = 300

TCP_RECONFIGURABLE_BRIDGES: dict[str, int] = {
    "satel_integra": 7094,
    "esphome": 6053,
}

TRANSIENT_LOCAL_DOMAINS: frozenset[str] = frozenset({
    "upnp",
    "cast",
    "sonos",
    "shelly",
    "hue",
    "dlna_dmr",
    "dlna_dms",
    "ipp",
    "brother",
    "yeelight",
    "broadlink",
    "xiaomi_miio",
    "wiz",
    "tplink",
    "wled",
    "mqtt",
    "zha",
    "sonoff",
    "androidtv_remote",
})

# Safe local integrations eligible for zero-credential auto-confirmation ONLY when HA's
# discovery flow step requires zero input fields (`data_schema == []`).
ZERO_CRED_LAN_DOMAINS: frozenset[str] = frozenset({
    "dlna_dmr",
    "dlna_dms",
    "upnp",
    "cast",
    "ipp",
    "wled",
    "wiz",
    "shelly",
    "esphome",
})

PIN_OR_BUTTON_GATED_DOMAINS: frozenset[str] = frozenset({
    "androidtv_remote",
    "apple_tv",
    "hue",
    "homekit_controller",
    "braviatv",
    "samsungtv",
    "webostv",
})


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
        # Only submit when zero credentials/inputs are required (`data_schema == []`)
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
# Universal Semantic Registry & Topology Sync over HA Core WebSocket API
# ---------------------------------------------------------------------------

def ascii_fold(text: str) -> str:
    tr = str.maketrans({
        "ą": "a", "ć": "c", "ę": "e", "ł": "l", "ń": "n",
        "ó": "o", "ś": "s", "ź": "z", "ż": "z",
    })
    return re.sub(r"[^a-z0-9]+", " ", text.lower().translate(tr)).strip()


def infer_binary_sensor_device_class(entity_id: str, raw_name: str, orig_class: str | None) -> str | None:
    """Infers true HA device_class when raw alarm integrations default everything to 'motion' or None."""
    if orig_class not in (None, "", "motion"):
        return None
    hay = ascii_fold(f"{raw_name} {entity_id.replace('.', ' ').replace('_', ' ')}")
    if re.search(r"\b(?:dym|dymu|smoke|alarm poz|pozar|fire)", hay):
        return "smoke"
    if re.search(r"(?:\bco\b|\bczad|\btlenek wegl|\bcarbon monoxide\b)", hay):
        return "carbon_monoxide"
    if re.search(r"(?:\bgaz\b|\bgazu\b|\bmetan\b|\blpg\b|\bgas\b)", hay):
        return "gas"
    if re.search(r"\b(?:zalan|wyciek|powodz|flood|water leak)", hay):
        return "moisture"
    if re.search(r"(?:\bbram[ayie]?\b|\bgate\b|\bgaraz \d+\b)", hay):
        return "garage_door"
    if re.search(r"(?:\bokn[oaie]?\b|\bwindow|\bvelux\b|\bdachow)", hay):
        return "window"
    if re.search(r"(?:\bdrzwi\b|\bdoor\b|\bwejsciow|\btarasow|\bbalkonow)", hay):
        return "door"
    if re.search(r"(?:\bko\b|\bkontaktron|\breed\b|\bmagnetyczn)", hay):
        return "opening"
    return None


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

    # Leave probabilistic hypotheses for Iconic Home's 1-click user confirmation cards!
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
        (r"(?:\bpg\b|\bpom gospodarcze|\bgospodarcz)", ("gospodarcz", "utility")),
        (r"\b(?:salon|living\b)", ("salon", "living")),
        (r"\b(?:wiatrolap|przedpokoj|hol\b|hallway)", ("wiatrolap", "przedpokoj", "hol", "hall")),
    ]
    for pat, stems in rules:
        if re.search(pat, hay):
            matched = find_area(*stems)
            if matched is not None:
                return matched
    return None


async def sync_ha_topology_once(token: str) -> int:
    try:
        import aiohttp  # type: ignore[import-not-found]
    except Exception:
        return 0

    now = time.time()
    if TOPOLOGY_STAMP_PATH.is_file():
        try:
            st_doc = json.loads(TOPOLOGY_STAMP_PATH.read_text(encoding="utf-8"))
            if now - float(st_doc.get("last_sync_at") or 0.0) < TOPOLOGY_SYNC_INTERVAL_SECONDS:
                return 0
        except Exception:
            pass

    changes = 0
    msg_id = 0

    async with aiohttp.ClientSession() as session:
        async with session.ws_connect("ws://supervisor/core/websocket", timeout=15, max_msg_size=16 * 1024 * 1024) as ws:
            hello = await ws.receive_json()
            if hello.get("type") != "auth_required":
                return 0
            await ws.send_json({"type": "auth", "access_token": token})
            auth_res = await ws.receive_json()
            if auth_res.get("type") != "auth_ok":
                return 0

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
                return 0

            # 1. Harmonize inconsistent sibling area names ("Chłopcy" -> "Pokój chłopców", "Pom. gospodarcze" -> "Pomieszczenie gospodarcze")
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

                if new_name and new_name != aname:
                    upd = await ws_call("config/area_registry/update", area_id=aid, name=new_name)
                    if upd is not None:
                        aname = new_name
                        changes += 1
                        print(f"[Iconic Home Care] Harmonized HA area '{aid}' -> '{new_name}'.", flush=True)
                areas_by_id[aid] = aname

            # 2. Bootstrap floor registry (`Parter`, `Piętro`, `Poddasze`) if HA has >=3 areas and 0 floors
            is_polish = any(
                any(tok in ascii_fold(nm) for tok in ("salon", "kuchnia", "sypialnia", "lazienka", "garaz", "chlopc", "strych"))
                for nm in areas_by_id.values()
            )
            floor_ids_by_level: dict[int, str] = {}
            if isinstance(floors, list) and len(floors) == 0 and len(areas_by_id) >= 3:
                needed_levels = {infer_floor_level_for_area(nm) for nm in areas_by_id.values()}
                level_labels = (
                    {0: "Parter", 1: "Piętro", 2: "Poddasze"}
                    if is_polish
                    else {0: "Ground floor", 1: "First floor", 2: "Attic"}
                )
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

            # 3. Enrich unassigned entities with high-confidence `area_id` & true `device_class`
            device_area_map: dict[str, str | None] = {}
            if isinstance(devices, list):
                for d in devices:
                    if isinstance(d, dict) and isinstance(d.get("id"), str):
                        device_area_map[d["id"]] = d.get("area_id") if isinstance(d.get("area_id"), str) else None

            for ent in entities:
                if not isinstance(ent, dict) or ent.get("disabled_by") is not None:
                    continue
                eid = str(ent.get("entity_id") or "")
                if "." not in eid:
                    continue
                domain = eid.split(".", 1)[0]
                if domain not in ("binary_sensor", "sensor", "light", "switch", "cover", "fan", "climate", "media_player"):
                    continue

                raw_name = str(ent.get("name") or ent.get("original_name") or eid)
                ent_area = ent.get("area_id")
                dev_id = ent.get("device_id")
                inherited_area = device_area_map.get(dev_id) if isinstance(dev_id, str) else None

                update_kwargs: dict[str, Any] = {}

                if ent_area is None and inherited_area is None:
                    matched_area = match_high_confidence_area_id(eid, domain, raw_name, areas_by_id)
                    if matched_area is not None:
                        update_kwargs["area_id"] = matched_area

                if domain == "binary_sensor" and ent.get("device_class") is None:
                    true_dc = infer_binary_sensor_device_class(eid, raw_name, ent.get("original_device_class"))
                    if true_dc is not None:
                        update_kwargs["device_class"] = true_dc

                if update_kwargs:
                    res = await ws_call("config/entity_registry/update", entity_id=eid, **update_kwargs)
                    if res is not None:
                        changes += 1

    try:
        TOPOLOGY_STAMP_PATH.parent.mkdir(parents=True, exist_ok=True)
        TOPOLOGY_STAMP_PATH.write_text(json.dumps({"last_sync_at": now, "changes": changes}), encoding="utf-8")
    except Exception:
        pass
    if changes > 0:
        print(f"[Iconic Home Care] Synchronized {changes} HA registry topology/sensor item(s).", flush=True)
    return changes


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

    if opts.get("auto_sync_topology", True) is not False:
        try:
            total += await sync_ha_topology_once(token)
        except Exception as exc:
            print(f"[Iconic Home Care] Topology sync notice: {exc}", flush=True)

    return total


if __name__ == "__main__":
    try:
        asyncio.run(run_cycle())
    except Exception as exc:
        print(f"[Iconic Home Care] Warning: {exc}", file=sys.stderr, flush=True)
