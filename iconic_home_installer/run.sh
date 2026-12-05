#!/bin/sh
# Iconic Home Bridge & Care Agent — signed files; bootstrap activation is manual.
set -eu

trap 'echo "[Iconic Home] Stopping Bridge & Care Agent add-on."; exit 0' TERM INT

TARGET_VER="$(python3 /care_version.py component)"
ADDON_VER="$(python3 /care_version.py addon)"

find_config_dir() {
  for cand in /homeassistant /config; do
    if [ -d "$cand" ] && [ -f "$cand/configuration.yaml" ]; then
      echo "$cand"
      return 0
    fi
  done
  for cand in /homeassistant /config; do
    if [ -d "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

prepare_files_if_requested() {
  CFG_DIR="$(find_config_dir || true)"
  if [ -z "$CFG_DIR" ]; then
    echo "[Iconic Home] Error: /homeassistant config mount not found." >&2
    return 1
  fi
  # The exact one-time owner choice is consumed durably before any file swap.
  # Fresh installation also only prepares files. Neither path restarts/reloads HA.
  python3 /care_bootstrap.py --config "$CFG_DIR"
}

echo "[Iconic Home] Bridge & Care Agent v$ADDON_VER started (integration target v$TARGET_VER, leased care channel)."
while true; do
  prepare_files_if_requested || true
  if command -v python3 >/dev/null 2>&1 && [ -f /care_agent.py ]; then
    python3 /care_agent.py --daemon || true
  fi
  sleep 5 &
  wait $! || true
done
