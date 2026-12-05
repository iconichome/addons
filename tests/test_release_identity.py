"""Trigger: a Care release updates metadata while an old literal survives in a caller.
Impact: conflicting home status/update diagnostics. Boundary: packaged metadata and
actual telemetry/permit envelopes. Existing heartbeat test covers its signed body.
All transports here are finite local recorders; no HA or Supervisor is needed.
"""
from __future__ import annotations

import asyncio
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_agent as agent
import care_bootstrap as bootstrap
import care_maintenance as maintenance
import care_version as versions


def manifest(version="3.2.1"):
    return json.dumps({"payload": {"schema": "iconic-home-release/1", "version": version}})


@pytest.mark.parametrize("config,bundle,expected", [
    ('version: "9.8.7"\n', manifest(), ("9.8.7", "3.2.1")),
    ("version: '9.8.7' # comment\n", manifest(), ("9.8.7", "3.2.1")),
    (None, manifest(), ("unknown", "3.2.1")),
    ('version: "9.8.7"\nversion: "9.8.6"\n', manifest(), ("unknown", "3.2.1")),
    ('version: "unreleased"\n', manifest(), ("unknown", "3.2.1")),
    ('version: "9.8.7"\n', None, ("9.8.7", "unknown")),
    ('version: "9.8.7"\n', '{"payload":', ("9.8.7", "unknown")),
    ('version: "9.8.7"\n', '{"payload":{"schema":"other","version":"3.2.1"}}', ("9.8.7", "unknown")),
])
def test_metadata_is_local_and_unknown_is_not_a_guessed_release(tmp_path, config, bundle, expected):
    for name, value in (("config.yaml", config), ("release-manifest.json", bundle)):
        if value is not None:
            (tmp_path / name).write_text(value)
    assert versions.read_versions(tmp_path) == expected


def test_packaged_target_matches_bootstrap_and_current_addon_metadata():
    addon, component = versions.read_versions()
    assert addon == "1.10.7" and component == "1.5.3"
    assert bootstrap.TARGET == component
    assert bootstrap.STAGE_ACTION == "stage-" + component
    assert bootstrap.RESTORE_ACTION == "restore-before-" + component


def test_telemetry_and_maintenance_send_the_packaged_addon_identity(tmp_path, monkeypatch):
    state = {"pairing_state": "active", "server_url": "https://home.example.test",
             "installation_id": "synthetic-home", "generation": 1,
             "selection_revision": 1, "selection_hash": "a" * 64, "selection": [],
             "private_key": "synthetic"}
    storage = tmp_path / ".storage"
    storage.mkdir()
    (storage / "synthetic-entry").write_text(json.dumps({"data": state}))
    entry = {"domain": "iconic_home", "disabled_by": None,
             "data": {"store_key": "synthetic-entry"}}
    monkeypatch.setattr(agent, "read_stored_entries", lambda _: {"entry": entry})
    monkeypatch.setattr(agent, "TELEMETRY_STAMP_PATH", tmp_path / "telemetry-stamp.json")
    signed = []
    def headers(key, path, raw):
        signed.append(raw)
        return {}
    monkeypatch.setattr(agent, "build_signed_connector_headers", headers)
    packets = []
    class Response:
        status = 200
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
        async def text(self):
            return "{}"
    class Session(Response):
        def post(self, url, *, data, **kwargs):
            assert signed[-1] == data
            packets.append(json.loads(data))
            return Response()
    monkeypatch.setitem(sys.modules, "aiohttp", SimpleNamespace(
        ClientSession=Session, ClientTimeout=lambda **kwargs: kwargs))
    assert asyncio.run(agent.push_signed_addon_telemetry("synthetic", tmp_path, {"devices": []})) == 1

    monkeypatch.setattr(maintenance, "native", lambda *args: {
        "supported": True, "ready": True, "code": "ready", "version": "1.5.3", "boot_id": "synthetic"})
    def open_request(request, **kwargs):
        assert signed[-1] == request.data
        body = json.loads(request.data)
        packets.append(body)
        return io.StringIO(json.dumps({"request_id": body["request_id"]}))
    monkeypatch.setattr(maintenance, "build_opener", lambda *args: SimpleNamespace(open=open_request))
    adapter = maintenance.Adapter(agent, "synthetic", tmp_path, entry, state,
        SimpleNamespace(cache=lambda _: None), {"release_id": "b" * 64}, None)
    monkeypatch.setattr(adapter, "current", lambda: True)
    adapter.refresh_permit()
    assert [packet["protocol"] for packet in packets] == ["ha-addon-telemetry/1", "ha-care/2"]
    assert all(packet["addon_version"] == versions.read_versions()[0] for packet in packets)
    assert len(signed) == 2
