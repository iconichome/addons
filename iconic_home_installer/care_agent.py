#!/usr/bin/env python3
"""Iconic Home HAOS Care Agent (runs inside the Supervisor Add-on container, outside HACS).

Uses Home Assistant's official Supervisor REST API (`/core/api/config/config_entries/...`)
to keep local LAN bridges (such as Satel Integra ETHM-1 and ESPHome) connected when a router
reassigns their DHCP IPv4 address, and gently reloads transient failed local integrations.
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
COOLDOWN_SECONDS = 900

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
    "androidtv_remote",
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


async def heal_once() -> int:
    opts = load_options()
    if opts.get("auto_heal_bridges", True) is False:
        return 0

    token = get_supervisor_token()
    cfg_dir = find_config_dir()
    if not token or cfg_dir is None:
        return 0

    try:
        status, live_entries = api_call(token, "GET", "config/config_entries/entry")
    except Exception:
        return 0
    if status != 200 or not isinstance(live_entries, list):
        return 0

    stored_by_id = read_stored_entries(cfg_dir)
    cooldowns = load_cooldowns()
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

    save_cooldowns(cooldowns)
    return actions_taken


if __name__ == "__main__":
    try:
        asyncio.run(heal_once())
    except Exception as exc:
        print(f"[Iconic Home Care] Warning: {exc}", file=sys.stderr, flush=True)
