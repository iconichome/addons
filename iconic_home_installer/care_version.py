"""Read packaged release metadata without Home Assistant or Supervisor access.

config.yaml is the add-on version source; the signed release manifest names the
bundled component. Reading its target is not signature verification or authority
to install it: care_update still verifies the complete signed release.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

UNKNOWN_VERSION = "unknown"
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_CONFIG_VERSION = re.compile(
    r"""^version:[ \t]*(?:"([0-9]+\.[0-9]+\.[0-9]+)"|'([0-9]+\.[0-9]+\.[0-9]+)'|([0-9]+\.[0-9]+\.[0-9]+))[ \t]*(?:#.*)?$"""
)


def _text(path: Path, limit: int) -> str:
    if path.is_symlink():
        raise ValueError("metadata_link")
    with path.open(encoding="utf-8") as file:
        value = file.read(limit + 1)
    if len(value) > limit:
        raise ValueError("metadata_size")
    return value


def read_versions(root: Path | None = None) -> tuple[str, str]:
    """Missing, ambiguous or invalid package metadata is explicitly unknown."""
    root = root if root is not None else Path(__file__).resolve().parent
    addon = component = UNKNOWN_VERSION
    try:
        rows = [line for line in _text(root / "config.yaml", 65536).splitlines()
                if line.startswith("version:")]
        match = _CONFIG_VERSION.fullmatch(rows[0]) if len(rows) == 1 else None
        if match:
            addon = next(value for value in match.groups() if value is not None)
    except (OSError, UnicodeError, ValueError):
        pass
    try:
        envelope = json.loads(_text(root / "release-manifest.json", 1048576))
        payload = envelope.get("payload") if isinstance(envelope, dict) else None
        version = payload.get("version") if isinstance(payload, dict) else None
        if (isinstance(version, str) and _VERSION.fullmatch(version)
                and payload.get("schema") == "iconic-home-release/1"):
            component = version
    except (OSError, UnicodeError, ValueError):
        pass
    return addon, component


ADDON_VERSION, COMPONENT_VERSION = read_versions()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("addon", "component"))
    args = parser.parse_args()
    print(ADDON_VERSION if args.kind == "addon" else COMPONENT_VERSION)
