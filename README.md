# Iconic Home for Home Assistant

Official Home Assistant OS companion for **[Iconic Home](https://iconichome.io)**.

The **Iconic Home Care 1.8.0** add-on installs the signed **Iconic Home 1.3.0** integration. Pair your home through the normal Iconic Home sign-in and approval flow. The integration establishes its policy trust during that pairing automatically.

Device care follows the owner's selected devices and separate care permission. Supported local integrations can be recovered from temporary connection failures, with a durable operation history and a check of the resulting Home Assistant state.

Each release is verified before installation, and the previous integration is retained for recovery. Upgrades of an existing installation require a current owner-approved maintenance window. The Care view lets the owner approve one fifteen-minute window for a specific signed release or withdraw it. The local updater defers while a protected ritual, nap/guest mode, manual override or an unavailable safety guard is present. Enabling the local update option alone never grants a restart. Installations without the qualified native maintenance guard need a separate explicit upgrade first; this release does not bypass that bootstrap boundary.

[![Add Iconic Home Add-on Repository](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Ficonichome%2Faddons)

[![Start Iconic Home Config Flow](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=iconic_home)
