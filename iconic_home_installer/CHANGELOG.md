## 1.12.1

- Refresh coordinator readiness from Home Assistant once per minute while idle. This prevents old observations from interrupting Care reports. An unavailable coordinator no longer appears ready on the next check.
- Keep routine weather, mesh and maintenance scans on their ten-minute cycle. A change to the shared device selection invalidates cached observations.
- Includes the same signed Iconic Home 1.5.3 integration. No Home Assistant Core restart or new pairing is required for this patch on Care 1.12.0.

## 1.12.0
- Living Home local environment telemetry (`ha-env-context/1`): reads local `weather.*` and `sun.sun` on the existing 10-minute cached cycle (<1 KB, zero coordinates/PII, zero extra HA polling load).

## 1.11.0

- Add Zigbee Mesh Guardian (`ha-mesh-health/1` privacy-safe LQI & offline router telemetry piggybacking on the 10-minute cached `zha/devices` read), non-intrusive radio latency self-test (`optimize_zigbee_mesh`), and owner-confirmed dead factory router cleanup (`prune_dead_zigbee_routers`).

## 1.10.9

- Keep HA registry/ZHA coordinator cache warm for 10 minutes during idle by ignoring `iconic_home` sequence file mtime churn, eliminating remaining 16-second WebSocket `zha/devices` queries.

## 1.10.8

- Eliminate idle journal fsync writes on read-only polls, cache ZHA coordinator and registry reads when `.storage` files are unchanged, and apply adaptive idle polling (15 s) plus exponential backoff on HTTP 403/429/5xx to keep Home Assistant responsive.

# Changelog

## 1.10.7

- Reports one packaged Care version consistently in startup logs, heartbeats, equipment telemetry and maintenance permit refreshes.
- Reads the bundled component target from its signed release manifest. Missing or invalid local metadata reports **unknown** without querying Home Assistant or Supervisor.
- Keeps the signed Iconic Home **1.5.3** bundle unchanged. Existing approvals, manual first activation and guarded recovery retain their current behavior.

## 1.10.6

- Bundles the signed Iconic Home **1.5.3** component.
- Fixes component update pauses accidentally renewed by exact read-only registry status and snapshot requests. Recognition requires the current connection and the same registered native service; execution, malformed requests and foreign or replaced services still pause maintenance.
- Preserves activity holds, protected routines, recovery checks and owner-approved maintenance windows. Updating Care alone does not authorize a component restart.
- Keeps earlier staging choices and receipts separate from consent for the new bundle.

## 1.10.5

- Bundles the signed Iconic Home **1.5.2** component.
- Adds owner-reviewed address repair for supported ESPHome connections, with authenticated identity verification before an approved change.
- Adds explicitly approved cycles for compatible native vacuum entities, with reserved power and native execution evidence. An uncertain result is not retried automatically.
- Existing homes continue to use the signed maintenance window and retained component recovery files.

## 1.10.4

- Corrects identification of the active ZHA coordinator using Home Assistant's read-only native device information.
- Supports Home Assistant 2026.11's configuration-entry representation. A missing or conflicting live coordinator identity keeps pairing unavailable.
- Retains the signed Iconic Home **1.5.1** component and the existing explicit pairing permissions.
