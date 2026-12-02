"""AT-10: discovery completes a typed read; an unknown action cannot become success."""
from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iconic_home_installer"))
import care_runtime as care
from test_care_execution import directive


@pytest.mark.parametrize("action,expected", [("scan_lan", "verified"), ("future_command", "unsupported")])
def test_read_only_discovery_and_unknown_catalog_action_have_truthful_receipts(tmp_path, action, expected):
    journal = care.Journal(tmp_path / "care.json")
    d = directive([action])
    row = journal.accept(d, "home-one")
    calls = []
    def api(token, method, path, body=None):
        calls.append((method, path))
        assert action == "scan_lan" and method == "GET" and path == "config/config_entries/flow"
        return 200, []
    result = asyncio.run(care.execute_actions(d, {"expires_at": int(time.time()) + 30},
        {"installation_id": "home-one"}, tmp_path, "synthetic-token", api, journal, row,
        {"auto_discover_lan": True}, lambda: True))
    assert result[0]["state"] == expected
    assert len(calls) == (1 if action == "scan_lan" else 0)
    if action == "scan_lan":
        assert result[0]["code"] == "discovery_read" and "recovered" not in result[0]
    journal.phase(row, expected, result)
    restored = care.Journal(tmp_path / "care.json")
    receipt = restored.data["outbox"]["home-one|" + d["id"]]
    assert receipt["state"] == expected and receipt["results"] == result
