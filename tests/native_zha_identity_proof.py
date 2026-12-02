"""Pinned native HA storage + ZHA identity boundary, no HA startup or radio effects.

Run in the existing Home Assistant 2026.11.2 image with --network none,
--read-only, a small /tmp tmpfs and /addon mounted read-only. This catches a
storage/compatibility DTO mismatch that legacy dictionary fixtures cannot.
"""
from __future__ import annotations
import asyncio
from collections import defaultdict
from datetime import datetime, timezone
import inspect
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

import orjson
from homeassistant.helpers.device_registry import DeviceEntry
from homeassistant.helpers.entity_registry import RegistryEntry
from homeassistant.components.zha.helpers import ZHADeviceProxy
from homeassistant.components.zha import websocket_api as native_ws
import zigpy.types as t

sys.path.insert(0, "/addon/iconic_home_installer")
import care_commissioning as care


def stored(entry):
    return json.loads(orjson.dumps(entry.as_storage_fragment))


def native_entity(entity_id, device_id):
    return RegistryEntry(entity_id=entity_id, unique_id=entity_id, platform="zha",
        capabilities={"supported_color_modes": ["brightness", "color_temp"]},
        config_entry_id="loaded-zha", config_subentry_id=None,
        created_at=datetime.now(timezone.utc), device_id=device_id, disabled_by=None,
        entity_category=None, has_entity_name=True, hidden_by=None, id=entity_id,
        object_id_base="fixture", options={}, original_device_class=None, original_icon=None,
        original_name="Synthetic light", suggested_object_id=None, supported_features=0,
        translation_key=None, unit_of_measurement=None)


class NativeProxy:
    # Exercise HA's actual DTO getters, with local-only synthetic protocol observations.
    device_info = ZHADeviceProxy.device_info
    zha_device_info = ZHADeviceProxy.zha_device_info

    def __init__(self, device, active):
        ieee = t.EUI64.convert(next(iter(device.identifiers))[1])
        info = SimpleNamespace(ieee=ieee, nwk=0 if active else 1,
            manufacturer="Synthetic", model="Proof", name="Zigbee Coordinator" if not active else "Unhelpful label",
            quirk_applied=False, quirk_class=None, exposes_features=[], manufacturer_code=None,
            power_source="Mains", lqi=None, rssi=None, last_seen=None, available=True,
            device_type="Coordinator" if active else "Router", signature={})
        self.device = SimpleNamespace(ieee=ieee, device_info=info, is_active_coordinator=active)
        self.device_id = device.id
        self.gateway_proxy = SimpleNamespace(hass=None, ha_entity_refs=defaultdict(list),
            gateway=SimpleNamespace(application_controller=SimpleNamespace(
                topology=SimpleNamespace(neighbors=defaultdict(list), routes=defaultdict(list)))))


async def main():
    coordinator = DeviceEntry(config_entry_id="loaded-zha", id="actual-coordinator",
        identifiers={("zha", "00:11:22:33:44:55:66:77")})
    orphan = DeviceEntry(config_entry_id="loaded-zha", id="orphan-root",
        identifiers={("zha", "10:11:22:33:44:55:66:77")})
    known = DeviceEntry(config_entry_id="loaded-zha", id="known-light", via_device_id=coordinator.id,
        identifiers={("zha", "20:11:22:33:44:55:66:77")})
    devices = {x.id: x for x in (coordinator, orphan, known)}
    proxies = {x.id: NativeProxy(x, x is coordinator) for x in devices.values()}
    received = []
    connection = SimpleNamespace(send_result=lambda message_id, data: received.append((message_id, data)))
    with patch("homeassistant.components.zha.helpers.dr.async_get", return_value=SimpleNamespace(async_get=devices.get)), \
         patch("homeassistant.components.zha.helpers.dr.async_get_effective_area_id", return_value=None), \
         patch.object(native_ws, "get_zha_gateway_proxy", return_value=SimpleNamespace(device_proxies=proxies)):
        await inspect.unwrap(native_ws.websocket_get_devices)(None, connection, {"id": 1, "type": "zha/devices"})
    assert len(received) == 1 and received[0][0] == 1
    live = care.coordinator_from_native_devices(received[0][1])
    assert live and live["device_reg_id"] == coordinator.id and live["nwk"] == 0
    assert set(live) == {"ieee", "device_reg_id", "nwk", "active_coordinator"}
    with tempfile.TemporaryDirectory() as temporary:
        cfg = Path(temporary); storage = cfg / ".storage"; storage.mkdir()
        rows = [stored(x) for x in devices.values()]
        assert all("config_entry_id" in x and "config_entries" not in x for x in rows)
        entities = [stored(native_entity("light.known", known.id))]
        def save():
            (storage / "core.device_registry").write_text(json.dumps({"data": {"devices": rows}}))
            (storage / "core.entity_registry").write_text(json.dumps({"data": {"entities": entities}}))
        save()
        entries = [{"domain": "zha", "entry_id": "loaded-zha", "state": "loaded"},
                   {"domain": "zha", "entry_id": "inactive-zha", "state": "not_loaded"}]
        state = {"selection": [{"entity_id": "light.known"}]}
        target, reason = care.target(cfg, entries, state, coordinator=live)
        assert reason == "ready" and target["device_id"] == coordinator.id
        assert care.target(cfg, entries, state)[0] is None
        assert care.target(cfg, entries, state, coordinator={**live, "device_reg_id": orphan.id})[0] is None
        new = DeviceEntry(config_entry_id="loaded-zha", id="new-light", via_device_id=coordinator.id,
            identifiers={("zha", "30:11:22:33:44:55:66:77")})
        rows.append(stored(new)); entities.append(stored(native_entity("light.new", new.id))); save()
        candidates = care.new_lights(cfg, {"target": target, "baseline_device_ids": list(devices)})
        assert len(candidates) == 1 and candidates[0]["entities"][0]["entity_id"] == "light.new"
        assert candidates[0]["entities"][0]["color_mode_mask"] == (1 << care.COLOR_MODES.index("brightness")) | (1 << care.COLOR_MODES.index("color_temp"))
    print(json.dumps({"status": "passed", "ha_version": "2026.11.2",
        "native_storage_serializer": "DeviceEntry/RegistryEntry.as_storage_fragment",
        "native_identity_getter": "ZHADeviceProxy.zha_device_info",
        "native_read_handler": "websocket_get_devices", "orphan_roots": 1,
        "active_coordinators": 1, "selected_new_lights": 0, "candidate_lights": 1,
        "network": "none", "ha_started": False, "radio_calls": 0, "physical_calls": 0}))


asyncio.run(main())
