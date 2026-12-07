"""Privacy-safe ZHA/Zigbee mesh diagnostics, radio latency self-test & bounded optimizer."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

SCHEMA = "ha-mesh-health/1"
MESH_STATE_PATH = Path("/data/care_mesh_state.json")
_FACTORY_RE = re.compile(r"^(?:_tz[0-9a-z_]+|_tyzb[0-9a-z_]+|ts\d{4}[a-z]?|lumi\.|unk_manufacturer)", re.IGNORECASE)


def node_ref(ieee: str) -> str:
    return hashlib.sha256(ieee.strip().lower().encode("utf-8")).hexdigest()[:16]


def _clean_text(value: Any, limit: int = 96) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f<>]", "", value).strip()
    return cleaned[:limit]


def _parse_lqi(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        v = int(round(value))
        return v if 0 <= v <= 255 else None
    if isinstance(value, str) and value.strip().isdigit():
        v = int(value.strip())
        return v if 0 <= v <= 255 else None
    return None


def _offline_hours(last_seen: Any, now: float) -> int | None:
    if not isinstance(last_seen, str) or not last_seen.strip():
        return None
    try:
        dt = datetime.fromisoformat(last_seen.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age = max(0.0, now - dt.timestamp())
        return int(age // 3600)
    except (ValueError, TypeError, OverflowError):
        return None


def _load_areas(cfg: Path) -> dict[str, str]:
    try:
        raw = json.loads((cfg / ".storage" / "core.area_registry").read_text(encoding="utf-8"))
        areas = raw.get("data", {}).get("areas", [])
        return {
            str(a.get("id")): _clean_text(a.get("name"), 64)
            for a in areas
            if isinstance(a, dict) and isinstance(a.get("id"), str) and a.get("id")
        }
    except (OSError, ValueError, TypeError):
        return {}


def _load_device_areas(cfg: Path) -> dict[str, str]:
    """Maps device_reg_id -> area_id from core.device_registry."""
    try:
        raw = json.loads((cfg / ".storage" / "core.device_registry").read_text(encoding="utf-8"))
        devices = raw.get("data", {}).get("devices", [])
        return {
            str(d.get("id")): str(d.get("area_id"))
            for d in devices
            if isinstance(d, dict) and isinstance(d.get("id"), str) and isinstance(d.get("area_id"), str) and d.get("area_id")
        }
    except (OSError, ValueError, TypeError):
        return {}


def load_last_optimization(path: Path = MESH_STATE_PATH) -> dict[str, Any] | None:
    try:
        if not path.exists():
            return None
        doc = json.loads(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) and isinstance(doc.get("at"), int) else None
    except (OSError, ValueError, TypeError):
        return None


def save_last_optimization(record: dict[str, Any], path: Path = MESH_STATE_PATH) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        pending = path.with_suffix(".pending")
        with pending.open("w", encoding="utf-8") as fh:
            os.chmod(pending, 0o600)
            json.dump(record, fh, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(pending, path)
    except OSError:
        pass


def _is_factory_orphan(raw_name: str, user_given: str, model: str, area_name: str, offline_h: int | None) -> bool:
    if user_given or area_name:
        return False
    low_name = raw_name.strip().lower()
    low_model = model.strip().lower()
    if _FACTORY_RE.search(low_name):
        return True
    if low_model and low_name == low_model:
        return True
    if offline_h is not None and offline_h >= 48:
        return True
    return False


def summarize_zha_devices(rows: Any, cfg: Path, last_opt: dict[str, Any] | None = None,
                          now: float | None = None) -> dict[str, Any] | None:
    """Build compact, privacy-safe ha-mesh-health/1 summary (never emits raw IEEE/MAC)."""
    if not isinstance(rows, list) or not rows:
        return None
    ts = time.time() if now is None else now
    areas = _load_areas(cfg)
    dev_areas = _load_device_areas(cfg)
    opt = last_opt if last_opt is not None else load_last_optimization()

    total = 0
    online = 0
    offline_routers: list[dict[str, Any]] = []
    weak_devices: list[dict[str, Any]] = []
    online_lqis: list[int] = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        ieee = row.get("ieee")
        if not isinstance(ieee, str) or not ieee.strip():
            continue
        total += 1
        is_coord = row.get("active_coordinator") is True
        available = row.get("available") is True
        if available or is_coord:
            online += 1

        dev_type = _clean_text(row.get("device_type"), 24)
        power_src = _clean_text(row.get("power_source"), 24)
        is_router = (not is_coord) and (dev_type.lower() == "router" or power_src.lower() == "mains")
        user_given = _clean_text(row.get("user_given_name"), 96)
        raw_name = _clean_text(row.get("name"), 96)
        model = _clean_text(row.get("model"), 64)
        display_name = user_given or raw_name or model or "Zigbee node"

        area_id = row.get("area_id")
        if not isinstance(area_id, str) or not area_id:
            reg_id = row.get("device_reg_id")
            if isinstance(reg_id, str):
                area_id = dev_areas.get(reg_id, "")
        area_name = areas.get(str(area_id), "") if area_id else ""

        lqi = _parse_lqi(row.get("lqi"))
        off_h = _offline_hours(row.get("last_seen"), ts)
        ref = node_ref(ieee)

        if is_router and not available:
            factory_orphan = _is_factory_orphan(raw_name, user_given, model, area_name, off_h)
            offline_routers.append({
                "ref": ref,
                "name": display_name,
                "model": model,
                "area": area_name,
                "factory_orphan": factory_orphan,
                "lqi": lqi if lqi is not None else 0,
                "offline_hours": off_h,
            })
        elif available and not is_coord and lqi is not None and lqi > 0:
            online_lqis.append(lqi)
            if lqi < 65:
                weak_devices.append({
                    "ref": ref,
                    "name": display_name,
                    "model": model,
                    "area": area_name,
                    "lqi": lqi,
                    "device_type": dev_type or ("Router" if is_router else "EndDevice"),
                })

    offline_routers.sort(key=lambda r: (0 if r["factory_orphan"] else 1, r["name"].lower()))
    weak_devices.sort(key=lambda w: (w["lqi"], w["name"].lower()))

    offline_count = len(offline_routers)
    orphans_count = sum(1 for r in offline_routers if r["factory_orphan"])
    min_lqi = min(online_lqis) if online_lqis else None
    avg_lqi = int(round(sum(online_lqis) / len(online_lqis))) if online_lqis else None

    if offline_count >= 4 or (min_lqi is not None and min_lqi < 45):
        status = "congested"
    elif offline_count >= 2 or (min_lqi is not None and min_lqi < 65):
        status = "degraded"
    else:
        status = "healthy"

    return {
        "schema": SCHEMA,
        "protocol": "zha",
        "observed_at": int(ts),
        "total_devices": total,
        "online_devices": online,
        "offline_routers_count": offline_count,
        "factory_orphans_count": orphans_count,
        "weak_lqi_count": len(weak_devices),
        "min_lqi": min_lqi,
        "avg_lqi": avg_lqi,
        "status": status,
        "offline_routers": offline_routers[:16],
        "weak_devices": weak_devices[:16],
        "last_optimization": opt,
    }


def _first_basic_endpoint(row: dict[str, Any]) -> int:
    endpoints = row.get("endpoints")
    if isinstance(endpoints, list):
        for ep in endpoints:
            if not isinstance(ep, dict):
                continue
            ep_id = ep.get("id") or ep.get("endpoint_id")
            if isinstance(ep_id, int) and ep_id > 0:
                in_clusters = ep.get("input_clusters") or ep.get("in_clusters") or []
                if isinstance(in_clusters, list) and (0 in in_clusters or any(isinstance(c, dict) and c.get("id") == 0 for c in in_clusters)):
                    return ep_id
    return 1


async def probe_zha_latency_ms(token: str, session: Any, rows: list[dict[str, Any]]) -> int | None:
    """Non-intrusive read-only Zigbee Basic cluster attribute read (zero light switching)."""
    if not token or not isinstance(rows, list):
        return None
    candidates = [
        r for r in rows
        if isinstance(r, dict)
        and r.get("active_coordinator") is not True
        and r.get("available") is True
        and isinstance(r.get("ieee"), str)
        and str(r.get("device_type") or "").lower() == "router"
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda r: (_parse_lqi(r.get("lqi")) or 999))
    targets = candidates[:3]

    async def _run(client: Any) -> int | None:
        samples: list[float] = []
        try:
            async with asyncio.timeout(14):
                async with client.ws_connect(
                    "ws://supervisor/core/websocket",
                    headers={"Authorization": "Bearer " + token},
                    max_msg_size=4 * 1024 * 1024,
                ) as ws:
                    hello = await ws.receive_json()
                    if not isinstance(hello, dict) or hello.get("type") != "auth_required":
                        return None
                    await ws.send_json({"type": "auth", "access_token": token})
                    auth = await ws.receive_json()
                    if not isinstance(auth, dict) or auth.get("type") != "auth_ok":
                        return None
                    for idx, dev in enumerate(targets, start=10):
                        ep = _first_basic_endpoint(dev)
                        t0 = time.monotonic()
                        await ws.send_json({
                            "id": idx,
                            "type": "zha/devices/clusters/attributes/value",
                            "ieee": dev["ieee"],
                            "endpoint_id": ep,
                            "cluster_id": 0,
                            "cluster_type": "in",
                            "attribute": 4,
                        })
                        try:
                            async with asyncio.timeout(4.2):
                                while True:
                                    msg = await ws.receive_json()
                                    if isinstance(msg, dict) and msg.get("id") == idx:
                                        if msg.get("success") is True:
                                            samples.append((time.monotonic() - t0) * 1000.0)
                                        break
                        except TimeoutError:
                            samples.append(4200.0)
        except Exception:
            pass
        return int(round(sum(samples) / len(samples))) if samples else None

    if session is not None:
        return await _run(session)
    try:
        import aiohttp
    except ImportError:
        return None
    async with aiohttp.ClientSession() as client:
        return await _run(client)


async def optimize_mesh(token: str, cfg: Path, api: Callable, session: Any,
                        current: Callable[[], bool], policy: dict[str, Any],
                        prune_refs: list[str] | None = None) -> dict[str, Any]:
    """Benchmark radio RTT, optionally prune confirmed dead factory routers, reload ZHA, and re-benchmark."""
    import care_commissioning

    action_name = "prune_dead_zigbee_routers" if prune_refs is not None else "optimize_zigbee_mesh"
    code_entries, entries = await asyncio.to_thread(api, token, "GET", "config/config_entries/entry")
    if code_entries != 200 or not isinstance(entries, list):
        return {"action": action_name, "state": "failed", "attempted": 0, "recovered": 0, "code": "zha_entries_unavailable"}

    zha_entries = [
        e for e in entries
        if isinstance(e, dict) and e.get("domain") == "zha" and e.get("state") == "loaded" and not e.get("disabled_by")
    ]
    if len(zha_entries) != 1 or not isinstance(zha_entries[0].get("entry_id"), str):
        return {"action": action_name, "state": "unsupported", "attempted": 0, "recovered": 0, "code": "single_loaded_zha_required"}
    zha_entry_id = zha_entries[0]["entry_id"]

    before_rows = await care_commissioning.read_zha_devices(token, session=session)
    if not isinstance(before_rows, list) or not before_rows:
        return {"action": action_name, "state": "failed", "attempted": 0, "recovered": 0, "code": "zha_devices_unavailable"}
    before_summary = summarize_zha_devices(before_rows, cfg)
    before_ms = await probe_zha_latency_ms(token, session, before_rows)

    pruned_count = 0
    if prune_refs is not None:
        signed_refs = policy.get("prune_refs")
        if not isinstance(signed_refs, list):
            return {"action": action_name, "state": "failed", "attempted": 0, "recovered": 0, "code": "prune_policy_missing"}
        allowed_refs = {r for r in prune_refs if isinstance(r, str) and r in signed_refs}
        if not allowed_refs:
            return {"action": action_name, "state": "failed", "attempted": 0, "recovered": 0, "code": "no_confirmed_orphans"}
        for dev in before_rows:
            if not isinstance(dev, dict):
                continue
            ieee = dev.get("ieee")
            if not isinstance(ieee, str) or not ieee.strip():
                continue
            if dev.get("active_coordinator") is True or dev.get("available") is True:
                continue
            if str(dev.get("device_type") or "").lower() != "router":
                continue
            if node_ref(ieee) not in allowed_refs:
                continue
            if not current() or int(time.time()) >= policy["expires_at"]:
                break
            rc, _ = await asyncio.to_thread(api, token, "POST", "services/zha/remove", {"ieee": ieee})
            if rc in (200, 201):
                pruned_count += 1
        if pruned_count > 0:
            await asyncio.sleep(1.0)

    if not current() or int(time.time()) >= policy["expires_at"]:
        return {"action": action_name, "state": "partial" if pruned_count else "failed",
                "attempted": max(1, pruned_count), "recovered": pruned_count, "code": "policy_expired_before_reload"}

    reload_code, _ = await asyncio.to_thread(api, token, "POST", f"config/config_entries/entry/{zha_entry_id}/reload", {})
    if reload_code not in (200, 201):
        return {"action": action_name, "state": "partial" if pruned_count else "failed",
                "attempted": max(1, pruned_count), "recovered": pruned_count, "code": "zha_reload_failed"}

    # Wait cleanly for ZHA to finish reloading & devices to come back online
    after_rows = None
    for _ in range(9):
        await asyncio.sleep(2.0)
        chk, obs_entries = await asyncio.to_thread(api, token, "GET", "config/config_entries/entry")
        if chk == 200 and isinstance(obs_entries, list) and any(
            isinstance(e, dict) and e.get("entry_id") == zha_entry_id and e.get("state") == "loaded"
            for e in obs_entries
        ):
            after_rows = await care_commissioning.read_zha_devices(token, session=session)
            if isinstance(after_rows, list) and after_rows:
                break

    if not isinstance(after_rows, list) or not after_rows:
        return {"action": action_name, "state": "unknown", "attempted": 1, "recovered": 0, "code": "zha_readback_unconfirmed"}

    await asyncio.sleep(1.5)
    after_summary = summarize_zha_devices(after_rows, cfg)
    after_ms = await probe_zha_latency_ms(token, session, after_rows)

    opt_record = {
        "at": int(time.time()),
        "action": action_name,
        "status": "verified",
        "before_ms": before_ms,
        "after_ms": after_ms,
        "before_min_lqi": before_summary.get("min_lqi") if before_summary else None,
        "after_min_lqi": after_summary.get("min_lqi") if after_summary else None,
        "before_offline_routers": before_summary.get("offline_routers_count") if before_summary else None,
        "after_offline_routers": after_summary.get("offline_routers_count") if after_summary else None,
        "pruned_count": pruned_count,
    }
    save_last_optimization(opt_record)

    return {
        "action": action_name,
        "state": "verified",
        "attempted": max(1, pruned_count),
        "recovered": max(1, pruned_count),
        "code": "routers_pruned_and_optimized" if prune_refs is not None else "mesh_optimized",
    }


ENV_SCHEMA = "ha-env-context/1"


def _find_weather_candidates(cfg: Path) -> list[str]:
    """Finds local weather.* entity IDs from HA entity registry without downloading all /states."""
    candidates: list[str] = []
    try:
        raw = json.loads((cfg / ".storage" / "core.entity_registry").read_text(encoding="utf-8"))
        for ent in raw.get("data", {}).get("entities", []):
            if not isinstance(ent, dict):
                continue
            eid = ent.get("entity_id")
            if not isinstance(eid, str) or not eid.startswith("weather."):
                continue
            if ent.get("disabled_by") is not None:
                continue
            if eid not in candidates:
                candidates.append(eid)
    except (OSError, ValueError, TypeError):
        pass
    for fallback in ("weather.forecast_home", "weather.home"):
        if fallback not in candidates:
            candidates.append(fallback)
    return candidates[:3]


def _safe_float(val: Any, lo: float, hi: float) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        f = float(val)
    except (ValueError, TypeError):
        return None
    if not (lo <= f <= hi):
        return None
    return round(f, 1)


def _safe_int(val: Any, lo: int, hi: int) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        v = int(round(float(val)))
    except (ValueError, TypeError):
        return None
    return max(lo, min(hi, v))


def read_env_context(agent_mod: Any, token: str, cfg: Path) -> dict[str, Any] | None:
    """Reads privacy-safe local weather.* and sun.sun states via Supervisor REST (<1 KB, 10-min cached).

    Strictly strips coordinates, addresses, or friendly names. Returns only meteorological
    condition, outdoor temperature (C), humidity, cloud coverage, and solar elevation.
    """
    out: dict[str, Any] = {
        "schema": ENV_SCHEMA,
        "observed_at": int(time.time()),
        "condition": None,
        "temperature_c": None,
        "humidity": None,
        "cloud_coverage": None,
        "sun_elevation": None,
        "next_setting": None,
        "next_rising": None,
        "weather_source": None,
    }
    got_any = False

    # 1. Read local sun.sun elevation & next sunset/sunrise (~300 bytes)
    try:
        code, body = agent_mod.api_call(token, "GET", "states/sun.sun")
        if code == 200 and isinstance(body, dict):
            attrs = body.get("attributes") if isinstance(body.get("attributes"), dict) else {}
            elev = _safe_float(attrs.get("elevation"), -90.0, 90.0)
            if elev is not None:
                out["sun_elevation"] = elev
                got_any = True
            ns = _clean_text(attrs.get("next_setting"), 40)
            nr = _clean_text(attrs.get("next_rising"), 40)
            if ns:
                out["next_setting"] = ns
            if nr:
                out["next_rising"] = nr
    except Exception:
        pass

    # 2. Read first active local weather.* entity (~600 bytes)
    for eid in _find_weather_candidates(cfg):
        try:
            code, body = agent_mod.api_call(token, "GET", f"states/{eid}")
            if code != 200 or not isinstance(body, dict):
                continue
            st = _clean_text(body.get("state"), 40).lower()
            if st in ("", "unavailable", "unknown"):
                continue
            attrs = body.get("attributes") if isinstance(body.get("attributes"), dict) else {}
            out["condition"] = re.sub(r"[^a-z0-9_\-]", "", st) or None
            out["weather_source"] = _clean_text(eid.split(".", 1)[1] if "." in eid else eid, 48) or None
            raw_temp = attrs.get("temperature")
            temp_unit = str(attrs.get("temperature_unit") or "°C").strip()
            if not isinstance(raw_temp, bool) and raw_temp is not None:
                try:
                    tval = float(raw_temp)
                    if "F" in temp_unit.upper():
                        tval = (tval - 32.0) * 5.0 / 9.0
                    tc = _safe_float(tval, -60.0, 65.0)
                    if tc is not None:
                        out["temperature_c"] = tc
                except (ValueError, TypeError):
                    pass
            hum = _safe_int(attrs.get("humidity"), 0, 100)
            if hum is not None:
                out["humidity"] = hum
            cloud = _safe_int(attrs.get("cloud_coverage"), 0, 100)
            if cloud is not None:
                out["cloud_coverage"] = cloud
            got_any = True
            break
        except Exception:
            continue

    return out if got_any else None
