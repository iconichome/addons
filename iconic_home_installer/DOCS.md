# Iconic Home Care 1.7.0

## Connect your home

Start the add-on to install the signed Iconic Home 1.2.0 integration. Complete the normal pairing and approve your selected devices in Iconic Home. The policy key is established automatically through that approved connection.

An installation paired before automatic policy enrollment needs one new pairing to enable delegated care. Existing manual controls remain available according to their current permissions.

## Let Iconic Home care for devices

Enable device care in Iconic Home for the devices you choose. Local write access in the Home Assistant integration and the add-on's care option must also be enabled.

Care currently covers selected devices belonging to supported local integrations with temporary setup failures. A repair can reload an integration only when all its registered devices are inside the approved selection. Recovery requires fresh, healthy reports from the selected entities after the reload. A loaded integration alone does not close the repair. Results distinguish a confirmed Home Assistant state from an accepted request or an uncertain result.

Each operation has one persistent identity. If the connection or process stops after a possible effect, the operation remains available for reconciliation. The local record prevents that uncertainty from causing another automatic attempt.

Pairing new devices uses an explicit request and a finite joining window.

## Updates and recovery

The first installation verifies the bundled release signature and every integration file. Later automatic updates are disabled by default and also require a current owner-approved maintenance window. This release candidate does not yet publish those windows, so upgrades of existing installations remain deferred even when `auto_update` is enabled.

The recovery engine retains the previous installation, restarts Home Assistant only within the approved window, and checks its readiness. If the candidate fails this check, recovery restores the previous installation. The same failed candidate is not retried automatically.

## Local options

| Option | Default | Effect |
| --- | --- | --- |
| `auto_update` | Off | Local permission for verified updates; an approved maintenance window is also required. |
| `auto_heal_bridges` | On | Permit supported repairs when the owner has also enabled scoped device care in Iconic Home. |
| `auto_discover_lan` | On | Permit care diagnostics using Home Assistant's existing discovery information. |
| `auto_sync_topology` | Off | Compatibility setting; room assignments stay under the existing Home Assistant and Iconic Home configuration. |

Disabling local write access pauses care effects. The Care view uses the add-on's current signed availability and local permission report.
