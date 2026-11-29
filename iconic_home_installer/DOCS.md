# Iconic Home Bridge Installer (`v1.2.0`)

- Automatically installs and updates the official **Iconic Home** (`iconic_home` `v1.1.0`) integration in Home Assistant OS.
- When `auto_heal_bridges` is enabled, uses Home Assistant's native Supervisor Config Flow API to recover local TCP bridges (such as Satel Integra ETHM-1 on port `7094` and ESPHome on port `6053`) after router DHCP IP changes and reloads transient failed local integrations.
