#!/bin/sh
# Iconic Home Bridge & Care Agent — signed candidate installation, durable recovery.
set -eu

trap 'echo "[Iconic Home] Stopping Bridge & Care Agent add-on."; exit 0' TERM INT

TARGET_VER="1.2.0"
ADDON_VER="1.7.0"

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

get_supervisor_token() {
  if [ -n "${SUPERVISOR_TOKEN:-}" ]; then
    echo "$SUPERVISOR_TOKEN"
    return 0
  fi
  if [ -f /run/s6/container_environment/SUPERVISOR_TOKEN ]; then
    cat /run/s6/container_environment/SUPERVISOR_TOKEN 2>/dev/null || true
    return 0
  fi
  echo ""
}

supervisor_post() {
  api_path="$1"
  json_body="$2"
  tok="$(get_supervisor_token)"
  if [ -z "$tok" ]; then
    return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -X POST \
      -H "Authorization: Bearer $tok" \
      -H "Content-Type: application/json" \
      -d "$json_body" \
      "http://supervisor/core/api/$api_path" >/dev/null 2>&1 || true
  fi
}

install_if_needed() {
  CFG_DIR="$(find_config_dir || true)"
  if [ -z "$CFG_DIR" ]; then
    echo "[Iconic Home] Error: /homeassistant config mount not found." >&2
    return 1
  fi

  COMP_DIR="$CFG_DIR/custom_components/iconic_home"
  INSTALLED_VER="0.0.0"
  if [ -f "$COMP_DIR/manifest.json" ]; then
    INSTALLED_VER="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$COMP_DIR/manifest.json" | head -n 1)"
    [ -z "$INSTALLED_VER" ] && INSTALLED_VER="0.0.0"
  fi

  # Recover an update already in progress before deciding whether a new update is allowed.
  python3 /care_update.py --recover --destination "$COMP_DIR" --target "$TARGET_VER" || return 1
  # No downgrade and no update while the local owner disabled auto_update.
  python3 /care_update.py --preflight --destination "$COMP_DIR" --target "$TARGET_VER" || return 0

  echo "[Iconic Home] Installing Iconic Home integration (iconic_home v$TARGET_VER) into $COMP_DIR..."
  mkdir -p "$CFG_DIR/custom_components"
  STAGE_DIR="$CFG_DIR/custom_components/.iconic_home_stage_$$"
  rm -rf "$STAGE_DIR"
  mkdir -p "$STAGE_DIR"

  python3 /care_update.py --archive /integration.tar.gz --stage "$STAGE_DIR" --destination "$COMP_DIR" --target "$TARGET_VER"

}

echo "[Iconic Home] Bridge & Care Agent v$ADDON_VER started (integration target v$TARGET_VER, leased care channel)."
while true; do
  install_if_needed || true
  if command -v python3 >/dev/null 2>&1 && [ -f /care_agent.py ]; then
    python3 /care_agent.py --daemon || true
  fi
  sleep 5 &
  wait $! || true
done
