"""Fresh functional readback and the occupied-home maintenance boundary."""
from __future__ import annotations

import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_runtime as care
import care_update as updater
from test_care_execution import release, directive


@pytest.mark.parametrize("evidence", ["stale", "unavailable", "healthy"])
def test_loaded_bridge_requires_fresh_healthy_selected_states_and_multiple_reloads_keep_guard(tmp_path, evidence):
    storage = tmp_path / ".storage"
    storage.mkdir()
    entities = [{"entity_id": f"light.{n}", "config_entry_id": n} for n in ("one", "two")]
    (storage / "core.entity_registry").write_text(json.dumps({"data": {"entities": entities}}))
    (storage / "core.device_registry").write_text('{"data":{"devices":[]}}')
    reloaded = []
    def api(token, method, path, body=None):
        if path.endswith("/reload"):
            reloaded.append(path.split("/")[-2])
            return 200, {}
        if path == "states":
            at = time.time() - 300 if evidence == "stale" else time.time()
            return 200, [{"entity_id": f"light.{n}", "state": "unavailable" if evidence == "unavailable" else "on",
                          "last_reported": datetime.fromtimestamp(at, timezone.utc).isoformat()} for n in ("one", "two")]
        return 200, [{"entry_id": n, "domain": "hue", "state": "loaded" if n in reloaded else "setup_retry"}
                     for n in ("one", "two")]
    journal = care.Journal(tmp_path / "care.json")
    d = directive(["reload_integrations"])
    row = journal.accept(d, "home-one")
    result = asyncio.run(care.execute_actions(d, {"expires_at": int(time.time()) + 30,
        "entity_ids": ["light.one", "light.two"]}, {"installation_id": "home-one"}, tmp_path,
        "synthetic-token", api, journal, row, {"auto_heal_bridges": True}, lambda: True))
    assert reloaded == ["one", "two"]  # A readback list must never shadow the live policy callback.
    assert result[0]["attempted"] == 2
    assert result[0]["state"] == ("verified" if evidence == "healthy" else "unknown")
    assert result[0]["recovered"] == (2 if evidence == "healthy" else 0)


@pytest.mark.parametrize("window", [None, lambda: False])
def test_existing_installation_never_updates_or_restarts_without_current_window(tmp_path, window):
    stage, manifest, pin = release(tmp_path)
    destination = tmp_path / "iconic_home"
    destination.mkdir()
    (destination / "manifest.json").write_text('{"version":"1.1.0"}')
    (destination / "__init__.py").write_text("# unchanged original")
    def no_effect():
        pytest.fail("an update toggle alone cannot restart a home")
    result = updater.install(stage, destination, "1.2.0", manifest, pin, True, no_effect, no_effect,
                             maintenance_window=window)
    assert result == "deferred_maintenance"
    assert (destination / "__init__.py").read_text() == "# unchanged original"
    assert stage.exists() and not destination.with_name("iconic_home.rollback").exists()


def test_window_closing_during_staging_restores_original_without_restart(tmp_path):
    stage, manifest, pin = release(tmp_path)
    destination = tmp_path / "iconic_home"
    destination.mkdir()
    (destination / "manifest.json").write_text('{"version":"1.1.0"}')
    (destination / "__init__.py").write_text("# unchanged original")
    allowed = iter([True, False])  # Explicit synthetic window; no publisher exists in the candidate.
    def no_effect():
        pytest.fail("a closed maintenance window cannot restart")
    assert updater.install(stage, destination, "1.2.0", manifest, pin, True, no_effect, no_effect,
                           maintenance_window=lambda: next(allowed)) == "deferred_maintenance"
    assert (destination / "__init__.py").read_text() == "# unchanged original"
    assert json.loads((tmp_path / ".iconic_home_update.json").read_text())["state"] == "deferred"


def test_recovery_also_waits_for_current_window(tmp_path):
    destination = tmp_path / "iconic_home"
    destination.mkdir()
    (destination / "manifest.json").write_text('{"version":"1.2.0"}')
    backup = tmp_path / "iconic_home.rollback"
    backup.mkdir()
    (backup / "manifest.json").write_text('{"version":"1.1.0"}')
    care.atomic(tmp_path / ".iconic_home_update.json", {"state": "checking", "from": "1.1.0", "to": "1.2.0"})
    def no_effect():
        pytest.fail("recovery cannot restart outside an approved window")
    assert updater.reconcile(destination, no_effect, no_effect, allow_resume=True) == "recovery_paused"
    assert backup.exists()
