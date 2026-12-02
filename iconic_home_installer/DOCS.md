# Iconic Home Care 1.8.0

## Connect your home

Start the add-on to install the signed Iconic Home 1.3.0 integration. Complete the normal pairing and approve your selected devices in Iconic Home. The policy key is established automatically through that approved connection.

An installation paired before automatic policy enrollment needs one new pairing to enable delegated care. Existing manual controls remain available according to their current permissions.

## Let Iconic Home care for devices

Enable device care in Iconic Home for the devices you choose. Local write access in the Home Assistant integration and the add-on's care option must also be enabled.

Care currently covers selected devices belonging to supported local integrations with temporary setup failures. A repair can reload an integration only when all its registered devices are inside the approved selection. Recovery requires fresh, healthy reports from the selected entities after the reload. A loaded integration alone does not close the repair. Results distinguish a confirmed Home Assistant state from an accepted request or an uncertain result.

Each operation has one persistent identity. If the connection or process stops after a possible effect, the operation remains available for reconciliation. The local record prevents that uncertainty from causing another automatic attempt.

Pairing new devices uses an explicit request and a finite joining window.

## Names and rooms

The owner can review and approve a specific change to a selected entity's display-name override or room assignment. A preview changes nothing. Approval applies only to the displayed changes, the current installation and its current shared selection. It does not grant permission to reorganize other devices, create rooms or change floors. Automatic migrations based on names or household assumptions remain disabled.

Home Assistant applies the approved fields together for each entity through its native registry. Iconic Home keeps the original values and checks for intervening edits before applying each entity change. The interface distinguishes a change visible in memory from one confirmed in Home Assistant's persistent registry. Losing a reply never creates a second operation.

Undo also starts with an exact preview and approval. It restores only verified changes whose current values and device dependencies still match. If someone has since changed the entity or its inherited room, Iconic Home leaves that change in place. Returning an override to its original empty value restores inheritance rather than replacing it with a guessed room.

## Updates and recovery

The first installation verifies the bundled release signature and every integration file. Later automatic updates are disabled by default and also require a current owner-approved maintenance window. Approve a specific release in the Iconic Home Care view for a fifteen-minute window, starting now or within the next day. You can withdraw the window from the same view. The window is a separate permission from device care and applies only to that release and installation.

The native Home Assistant guard checks the current window, actual managed runs, manual priority, nap/guest mode and the selected installation again immediately before a restart. Multiple Iconic Home installations on one HA host and unqualified HA versions are refused. The current native-provenance qualification is HA 2026.10.1; this is not a claim of qualification on another version.

The updater verifies the release signature and all bundled files before staging, retains the previous installation and checks the loaded component version and a new native instance after restarting. If an attempted restart loses its response, the same operation remains unknown until readback settles it; it never sends another restart to resolve that uncertainty. Restoring files and confirming a running rollback are separate outcomes, and rollback restarts require a fresh window and local preflight as well.

Earlier component versions without this guard cannot authorize their own automatic upgrade through it. They require a separate explicit local upgrade. This bootstrap limitation is displayed as unavailable rather than treated as permission to restart.

## Local options

| Option | Default | Effect |
| --- | --- | --- |
| `auto_update` | Off | Local permission for verified updates; an approved maintenance window is also required. |
| `auto_heal_bridges` | On | Permit supported repairs when the owner has also enabled scoped device care in Iconic Home. |
| `auto_discover_lan` | On | Permit care diagnostics using Home Assistant's existing discovery information. |
| `auto_sync_topology` | Off | Compatibility setting; room assignments stay under the existing Home Assistant and Iconic Home configuration. |

Disabling local write access pauses care effects. The Care view uses the add-on's current signed availability and local permission report.
