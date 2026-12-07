# Iconic Home Care 1.10.8

## Release identity

Care uses the version in its packaged add-on configuration for its startup log and signed availability reports. Its component target comes from the bundled signed release manifest. Reading metadata works without Home Assistant or Supervisor; missing or invalid metadata is reported as **unknown**. Installation still requires verification of the signed bundle and every component file. Care 1.10.8 carries the same signed Iconic Home 1.5.3 component as Care 1.10.6.

## Connect your home

Start the add-on to prepare the signed Iconic Home 1.5.3 integration files. Wait for the log message **Files ready**. When convenient, restart Home Assistant manually from its normal controls, then complete the normal pairing and approve your selected devices in Iconic Home. The add-on does not restart Home Assistant during first installation. The policy key is established automatically through your approved connection.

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

## Motion lighting

An approved motion routine can turn selected lights on when movement returns and switch them off after the chosen clear interval. It switches off only lights the same routine actually turned on. A light already on, or later adjusted by a resident or another action, stays under that person's control. Repeated movement starts a fresh clear interval without another on request.

These routines run locally with the browser closed. Pausing, reloading, changing the approved routine or restarting the integration ends its old permission to switch off. It cannot reconstruct that permission from a light that is still on. A clear motion sensor describes its observation; it does not prove that the room is empty.

## Updates and recovery

The first installation verifies the bundled release signature and every integration file, then waits for your manual restart. Later automatic updates are disabled by default and also require a current owner-approved maintenance window. Approve a specific release in the Iconic Home Care view for a fifteen-minute window, starting now or within the next day. You can withdraw the window from the same view. The window is a separate permission from device care and applies only to that release and installation.

The native Home Assistant guard checks the current window, actual managed runs, manual priority, nap/guest mode and the selected installation again immediately before a restart. Multiple Iconic Home installations on one HA host and unqualified HA versions are refused. The current native-provenance qualification covers exact HA 2026.10.1 and 2026.11.2; other builds require their own qualification.

The updater verifies the release signature and all bundled files before staging, retains the previous installation and checks the loaded component version and a new native instance after restarting. If an attempted restart loses its response, the same operation remains uncertain until readback settles it; it never repeats that attempt to resolve uncertainty. Restoring files and confirming a running rollback are separate outcomes. An older maintenance approval does not gain any new recovery permission when software is upgraded.

### Guarded recovery

When the currently running integration supports guarded recovery, a **new** approval can explicitly include one recovery attempt for that specific update. The approval allows the initial update and, if its component fails to start correctly, restoration of the exact saved component followed by at most one recovery restart. This is separate from permission to repair devices. An existing or pending maintenance window is never upgraded to include it.

Before replacing files, Home Assistant itself checks its running configuration and capabilities and durably records the exact current and candidate files. The updater keeps a private copy of **automations.yaml** and **scenes.yaml**, together with a fingerprint of their includes in **configuration.yaml**. This supported configuration copy is not a full Home Assistant backup. It does not contain or restore credentials, configuration entries, registries, consent, manual-priority holds or execution journals. The current profile does not migrate YAML, so recovery verifies the saved configuration and leaves it untouched. An intervening manual edit prevents automatic restoration rather than being overwritten.

Recovery permission lasts at most ten minutes from the original preflight and never beyond the approved window. It cannot be renewed by polling or by the failed component. Disabling updates, replacing or withdrawing the window, changing the installation or selection, or a protected household interval blocks further recovery effects. The fixed recovery path needs the earlier durable native record even when the new component cannot expose its guard. Losing a restart reply consumes that attempt; it cannot cause a second restart.

A loaded component or an accepted restart is not reported as completion. The native integration must confirm the exact files, installation, configuration wiring and all previously available capabilities from a new process, then remain healthy for at least **two minutes** with fresh probes. A failed or interrupted probe restarts that health interval. Uncertain results remain visible for review. The fallback Supervisor transport and whole-host restart behavior still require deployment qualification on the actual supported Home Assistant OS host; an isolated core-process test alone does not establish that result.

### Move an older home to this release

For an existing Iconic Home component older than 1.3.0, use this one-time local action:

1. Open **Iconic Home Care → Configuration** in Home Assistant.
2. Keep **auto_update** off and choose **stage-1.5.3** for **bootstrap_action**. Save, then restart **only the Iconic Home Care add-on**.
3. Wait for **Files ready for v1.5.3** in the add-on log. The previous component files are retained. The currently running Home Assistant has not been restarted.
4. At a convenient time, restart **Home Assistant** yourself from its normal controls. Complete a new pairing if your older connection has not yet established policy trust.

This action applies only to the signed 1.5.3 bundle delivered with this add-on and one existing installation. Earlier stage-1.4.0, stage-1.5.0, stage-1.5.1 and stage-1.5.2 choices remain inactive and never approve this newer version; select none to clear them. Completed 1.4.0, 1.5.0, 1.5.1 and 1.5.2 receipts remain readable and do not block a separately approved maintenance window. It is separate from automatic updates. You can return the option to **none** after staging; leaving it selected cannot install a future bundle or repeat the operation. Already qualified installations continue to use an approved maintenance window.

If staging is interrupted, the result stays uncertain and the add-on does not repeat the swap or request a restart. Keep the receipt and retained files for review. Before activation has been confirmed, **restore-before-1.5.3** is an explicit one-time request to restore the saved original files. It refuses to overwrite a newer manual edit or a changed installation. A successful file restore also waits for your manual restart; it does not claim that the old component is already running.

The local receipt survives an add-on restart. Prepared files are confirmed as active only after a read-only check sees the exact new native component loaded. If the same Home Assistant entry pairs with the same home again before that check, Care recognizes the new generation-specific store and can still confirm activation. This does not renew staging or restore permission; those remain bound to the original pairing. An unreadable or uncertain receipt blocks automatic update and recovery writes.

## Local options

| Option | Default | Effect |
| --- | --- | --- |
| `bootstrap_action` | `none` | One-time preparation of the bundled 1.5.3 files, or exact restoration before activation; Home Assistant restart is always manual. |
| `auto_update` | Off | Local permission for verified updates; an approved maintenance window is also required. |
| `auto_heal_bridges` | On | Permit supported repairs when the owner has also enabled scoped device care in Iconic Home. |
| `auto_discover_lan` | On | Permit care diagnostics using Home Assistant's existing discovery information. |
| `auto_sync_topology` | Off | Compatibility setting; room assignments stay under the existing Home Assistant and Iconic Home configuration. |

Disabling local write access pauses care effects. The Care view uses the add-on's current signed availability and local permission report.


## Guided introduction of one ZHA light

Care includes a targeted commissioning capability. Open the **one light introduction** in Iconic Home. The guided join step is offered only when Care reports exactly one loaded ZHA entry, a native coordinator IEEE identity and a selected entity anchored to that network. Inactive ZHA entries are not treated as active networks or automatically diagnosed as failures. Other protocols remain available through their normal Home Assistant setup; this workflow does not open MQTT or every coordinator.

The owner separately approves a 120-second join request and observation of new light metadata. The signed request binds the current home, generation, selection, coordinator, fixed duration and observation deadline. Care journals the closure obligation before sending the one ZHA request. A lost reply or process restart never reopens the window. Closing sends only duration zero to the same freshly identified coordinator. The UI distinguishes request acceptance and bounded expiry from an independent measurement of the radio state.

Only new native device-registry children of this coordinator with enabled light entities are proposed. This is reported identity and capability metadata, not a radio challenge, wiring verification or a physical lamp test. The owner must recognize the physical device, choose exactly one current Discovery offer and confirm its scope. The native Discovery acknowledgement remains the only step that expands the selected entity set. A separate existing preview/apply approval saves the chosen name and room in Iconic Home. It does not change Home Assistant areas or automatically extend scenes, panels or delegations.

Candidate observation checks current local consent, generation, selection and care options both before reading and before saving. Revocation or a local pause allows only the narrowing close request and discards candidate metadata. Candidate names, IEEE identifiers and baseline IDs have an 1800-second retention deadline. The existing Care poll and owner workflow erase expired metadata on their next activity; a stopped/offline process cannot run cleanup until it resumes. Minimal closure/idempotency metadata remains, and a still-unconfirmed local close retains only the original target needed to request closure. Home disconnection and native customer erasure use the existing generation-scoped Guardian purge. Private export contains only workflow times, closure evidence and already selected approved entity references, never unselected candidates or baseline identifiers.

No network join, reset sequence, relay test or physical commissioning has been performed by the isolated qualification suite. A real device may be introduced only through the visible owner approvals above.

Care reads the active coordinator from Home Assistant's read-only `zha/devices`
WebSocket response. Its native `active_coordinator`, IEEE, registry ID and network
address zero must match the one loaded ZHA entry and its device registry. A missing
or conflicting live identity disables the window; there is no name, root-device,
port-scan or network-settings fallback. The adapter understands Home Assistant
2026.11's singular `config_entry_id` storage and the older compatibility shape.
This includes identification of newly joined lights. No Zigbee network keys are
requested. Qualification uses the pinned HA 2026.11.2 storage serializers and ZHA
read handler, as well as a real read-only coordinator comparison; no live pairing
window is part of that readback.


## Component 1.5.2 in Care 1.10.5

This bundle adds a narrowly supported ESPHome address-repair review and an explicitly approved vacuum cycle. Existing installations use the same signed maintenance window; installing this Care version does not itself approve a component restart. The previous component files and the existing maintenance recovery journal are retained.

ESPHome repair requires an existing encrypted native API connection, an unambiguous registered identity, currently selected T1 anchors and one owner-entered private IPv4 address. A successful authenticated identity preview is separate from owner approval under current configuration-write permission. The home checks the identity again before changing only that entry's host and requesting one native reload. Connection success requires Home Assistant to report the matching device at the approved new address. Unsupported or mixed T2 targets, a healthy connection and uncertain results remain unavailable; no subnet scan or automatic retry is performed.

The vacuum workflow is offered only for a native vacuum with the required START capability and a current approved plan. Each occurrence reserves its declared power before one start. An uncertain reply or restart never starts it again; completion needs native evidence from that cycle. No physical vacuum or ESPHome repair is claimed by this package's isolated qualification.


## Component 1.5.3 in Care 1.10.6

This bundle fixes maintenance classification of exact read-only registry status and snapshot calls. Those reads no longer renew a short activity pause. The native parser, current connection and actual registered service must all match; execution, malformed requests, a replaced service and another connection still pause maintenance. This does not shorten or clear activity holds caused by devices, protected runs, recovery or household modes.

The existing owner-approved maintenance window remains necessary for a qualified home. Updating Care alone neither installs this component nor authorizes a restart. Earlier bundles, receipts and their restoration boundaries remain separate; an older staging choice does not approve version 1.5.3.
