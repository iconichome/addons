"""Leased, policy-bound HA care. Journal survives crashes; uncertainty never retries a write."""
from __future__ import annotations
import asyncio
import base64
import hashlib
import json
import os
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit
import delegation_policy
import care_commissioning
import care_mesh
from care_version import ADDON_VERSION

SCHEMA = "ha-care/2"
CAPABILITIES = [SCHEMA, "scan_lan", "reload_integrations", "permit_join", "registry_curation", care_commissioning.CAPABILITY, "optimize_zigbee_mesh", "prune_dead_zigbee_routers"]
TERMINAL = {"verified", "partial", "failed", "unsupported", "unknown", "conflict"}
SAFE_RELOAD = {"cast", "sonos", "shelly", "hue", "dlna_dmr", "yeelight", "broadlink", "wiz", "tplink", "wled"}
JOURNAL = Path("/data/care_execution.json")


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".pending")
    with pending.open("w", encoding="utf-8") as file:
        os.chmod(pending, 0o600)
        json.dump(value, file, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        file.flush()
        os.fsync(file.fileno())
    os.replace(pending, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Journal:
    def __init__(self, path: Path = JOURNAL):
        self.path = path
        dirty = False
        if path.exists():
            self.data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(self.data, dict) or self.data.get("schema") != SCHEMA:
                raise ValueError("care_journal_invalid")
        else:
            self.data = {"schema": SCHEMA, "operations": {}, "outbox": {}, "pairing": {}}
            dirty = True
        if "policies" not in self.data:
            self.data["policies"] = {}
            dirty = True
        # A crash after started can follow an effect. Keep the same ID and report uncertainty.
        for record in self.data["operations"].values():
            if record["state"] == "started":
                record.update(state="unknown", results=[{"action": a, "state": "unknown", "code": "interrupted_after_start"}
                                                       for a in record["actions"]])
                self.data["outbox"][self.outbox_key(record)] = self.receipt(record)
                dirty = True
        if dirty:
            self.save()

    def save(self) -> None:
        atomic(self.path, self.data)

    @staticmethod
    def policy_key(state: dict) -> str:
        return state["installation_id"] + "|" + str(state["generation"])

    def applied_policy(self, state: dict) -> dict | None:
        return self.data["policies"].get(self.policy_key(state))

    def apply_policy(self, state: dict, record: dict) -> None:
        key = self.policy_key(state)
        prior = self.data["policies"].get(key)
        self.data["policies"][key] = record
        try:
            self.save()
        except Exception:
            if prior is None:
                self.data["policies"].pop(key, None)
            else:
                self.data["policies"][key] = prior
            raise  # No application ACK can escape a failed journal barrier.

    @staticmethod
    def outbox_key(record: dict) -> str:
        return record["installation_id"] + "|" + record["id"]

    @staticmethod
    def receipt(record: dict) -> dict:
        return {key: record[key] for key in ("id", "delivery_id", "state", "results", "registry_result") if key in record}

    @staticmethod
    def binding_of(directive: dict) -> dict | None:
        envelope = directive.get("registry_command", directive.get("policy"))
        payload = envelope.get("payload") if isinstance(envelope, dict) else None
        keys = ("installation_id", "generation", "selection_revision", "selection_hash")
        return {key: payload[key] for key in keys} if isinstance(payload, dict) and all(key in payload for key in keys) else None

    def pending_for(self, state: dict) -> dict | None:
        # A previous consent generation cannot publish a result under the new key.
        # Keep its evidence locally; it must not block or leak into the new queue.
        for key, receipt in self.data["outbox"].items():
            record = self.data["operations"].get(key, {})
            binding = record.get("binding")
            if binding is None and isinstance(record.get("registry_command"), dict):
                binding = {name: record["registry_command"].get(name) for name in
                           ("installation_id", "generation", "selection_revision", "selection_hash")}
            if isinstance(binding, dict) and all(binding.get(name) == state.get(name) for name in
                    ("installation_id", "generation", "selection_revision", "selection_hash")):
                return receipt
        return None

    def accept(self, directive: dict, installation: str) -> dict:
        key = installation + "|" + directive["id"]
        prior = self.data["operations"].get(key)
        binding = self.binding_of(directive)
        core = {k: directive[k] for k in ("id", "actions", "permit_join_seconds")}
        if "permit_join" in directive.get("actions", []):
            core["permit_join_target"] = directive.get("permit_join_target")
        if "registry_command" in directive:
            import registry_policy
            core["registry_command"] = registry_policy.immutable(directive["registry_command"]["payload"])
        fingerprint = hashlib.sha256(canonical(core)).hexdigest()
        if prior:
            if prior.get("binding") != binding:
                raise ValueError("directive_scope_changed")
            if prior["fingerprint"] != fingerprint:
                raise ValueError("directive_changed")
            # Lease redelivery has the same operation, never a new write. Update only delivery receipt binding.
            prior["delivery_id"] = directive["delivery_id"]
            self.data["outbox"][self.outbox_key(prior)] = self.receipt(prior)
            self.save()
            return prior
        now = int(time.time())
        records = self.data["operations"]
        for oldkey in list(records):
            row = records[oldkey]
            if row["state"] in TERMINAL and row["created_at"] < now - 30 * 86400 and self.outbox_key(row) not in self.data["outbox"]:
                del records[oldkey]
        if len(records) >= 500:
            raise ValueError("care_journal_full")
        record = {"id": directive["id"], "delivery_id": directive["delivery_id"], "installation_id": installation,
                  "fingerprint": fingerprint, "actions": directive["actions"], "state": "received", "created_at": now, "binding": binding,
                  "results": []}
        if "registry_command" in directive:
            record["registry_command"] = directive["registry_command"]["payload"]
        records[key] = record
        self.data["outbox"][self.outbox_key(record)] = self.receipt(record)
        self.save()
        return record

    def phase(self, record: dict, state: str, results: list | None = None) -> None:
        record["state"] = state
        if results is not None:
            record["results"] = results
        self.data["outbox"][self.outbox_key(record)] = self.receipt(record)
        self.save()

    def acknowledge(self, response: dict, installation: str) -> None:
        identity, state = response.get("acknowledged_directive_id"), response.get("acknowledged_state")
        if not isinstance(identity, str):
            return
        key = installation + "|" + identity
        pending = self.data["outbox"].get(key)
        if pending and pending["state"] == state:
            self.data["outbox"].pop(key)
            self.save()


def verify_policy(envelope: dict, pinned_key: str, state: dict, directive: dict, local_writes: bool, now: int,
                  applied: dict | None = None) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not pinned_key or not isinstance(envelope, dict):
        raise ValueError("care_policy_unavailable")
    public = decode(pinned_key)
    if len(public) != 32 or envelope.get("key_id") != hashlib.sha256(public).hexdigest():
        raise ValueError("care_policy_issuer_mismatch")
    policy = envelope.get("payload")
    if not isinstance(policy, dict):
        raise ValueError("care_policy_invalid")
    signature = envelope.get("signature")
    if not isinstance(signature, str):
        raise ValueError("care_policy_unsigned")
    Ed25519PublicKey.from_public_bytes(public).verify(decode(signature),
        b"helpdraft.iconic-home.care-policy/2\n" + canonical(policy))
    for field in ("installation_id", "generation", "selection_revision", "selection_hash"):
        if policy.get(field) != state.get(field):
            raise ValueError("care_policy_binding")
    if policy.get("schema") != "ha-care-policy/2" or policy.get("directive_id") != directive.get("id"):
        raise ValueError("care_policy_binding")
    if not isinstance(policy.get("issued_at"), int) or not isinstance(policy.get("expires_at"), int):
        raise ValueError("care_policy_invalid")
    if policy["issued_at"] > now + 2 or policy["expires_at"] <= now or policy["expires_at"] > policy["issued_at"] + 30:
        raise ValueError("care_policy_expired")
    if policy.get("autonomy_mode") not in {"concierge", "advisor"} or policy.get("writes_enabled") is not True:
        raise ValueError("care_paused")
    if not local_writes:
        raise ValueError("local_writes_disabled")
    if not set(directive.get("actions", [])).issubset(set(policy.get("actions", []))):
        raise ValueError("care_action_out_of_scope")
    if "permit_join" in directive.get("actions", []) and not care_commissioning.policy_matches(directive, policy):
        raise ValueError("care_pairing_target_mismatch")
    if "prune_dead_zigbee_routers" in directive.get("actions", []):
        p_refs = policy.get("prune_refs")
        d_refs = directive.get("prune_refs")
        if not isinstance(p_refs, list) or not isinstance(d_refs, list) or not d_refs or not set(d_refs).issubset(set(p_refs)):
            raise ValueError("care_prune_target_mismatch")
    if type(policy.get("delegation_version")) is int:
        delegation_policy.assert_not_revoked(applied, state, "device_care", policy["delegation_version"],
            policy["entity_ids"], [action for action in policy["actions"] if action == "reload_integrations"])
    return policy


def scoped_telemetry(telemetry: dict, state: dict) -> dict:
    """No global registry export; every identity/name is bound to the exact selected entity."""
    selected = {row["entity_id"] for row in state.get("selection", [])
                if isinstance(row, dict) and isinstance(row.get("entity_id"), str)}
    return {"broadlink_remotes": [], "addons_and_bridges": [],
            "ha_scripts": [r for r in telemetry.get("ha_scripts", [])
                           if isinstance(r, dict) and r.get("entity_id") in selected],
            "multi_gang_switches": [r for r in telemetry.get("multi_gang_switches", [])
                                   if isinstance(r, dict) and isinstance(r.get("entity_ids"), list)
                                   and r["entity_ids"] and set(r["entity_ids"]).issubset(selected)],
            "light_groups": {k: v for k, v in telemetry.get("light_groups", {}).items()
                             if k in selected and isinstance(v, list) and set(v).issubset(selected)},
            "entity_hints": {k: v for k, v in telemetry.get("entity_hints", {}).items() if k in selected}}


def stored_registry(config: Path, name: str) -> list:
    try:
        data = json.loads((config / ".storage" / name).read_text(encoding="utf-8"))["data"]
        return data.get("entities", data.get("devices", []))
    except (OSError, KeyError, ValueError):
        return []


def scoped_entry_entities(config: Path, entity_ids: list[str]) -> dict[str, set[str]]:
    """Reload a gateway only when ALL its registered dependents are in the granted target set."""
    allowed = set(entity_ids)
    entry_entities: dict[str, set[str]] = {}
    devices = {d.get("id"): d for d in stored_registry(config, "core.device_registry")}
    for entity in stored_registry(config, "core.entity_registry"):
        entries = set(entity.get("config_entry_id") and [entity["config_entry_id"]] or [])
        entries.update(devices.get(entity.get("device_id"), {}).get("config_entries", []))
        for entry in entries:
            entry_entities.setdefault(entry, set()).add(entity.get("entity_id", ""))
    return {entry: ids for entry, ids in entry_entities.items() if ids and ids.issubset(allowed)}


def scoped_entries(config: Path, entity_ids: list[str]) -> set[str]:
    return set(scoped_entry_entities(config, entity_ids))


def fresh_healthy_states(rows: Any, targets: set[str], started: float) -> bool:
    """Fresh HA state is functional readback; HTTP 200 / integration loaded alone is not."""
    if not isinstance(rows, list) or not targets:
        return False
    by_id = {row.get("entity_id"): row for row in rows if isinstance(row, dict)}
    for entity_id in targets:
        row = by_id.get(entity_id)
        if not isinstance(row, dict) or not isinstance(row.get("state"), str) or row["state"].lower() in {
                "", "unknown", "unavailable", "nan", "inf", "-inf", "infinity", "-infinity"}:
            return False
        value = row.get("last_reported") or row.get("last_updated")
        try:
            if not isinstance(value, str):
                return False
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if stamp.tzinfo is None or not started <= stamp.timestamp() <= time.time() + 3:
                return False
        except (ValueError, TypeError, OverflowError):
            return False
    return True


def bridge_identity_matches(expected: dict, observed: dict) -> bool:
    """Open TCP port and same model are never identity. Require authenticated protocol ID and pinned MAC."""
    if observed.get("authenticated") is not True or observed.get("protocol") != expected.get("protocol"):
        return False
    return bool(expected.get("unique_id") and expected.get("mac")
                and observed.get("unique_id") == expected["unique_id"]
                and str(observed.get("mac", "")).lower() == str(expected["mac"]).lower())


async def execute_actions(directive: dict, policy: dict, state: dict, cfg: Path, token: str,
                          api: Callable, journal: Journal, record: dict, opts: dict,
                          current: Callable[[], bool] | None = None, session: Any = None) -> list:
    results = []
    for action in directive["actions"]:
        # Bound policy freshness at EACH effect, not only at poll admission.
        if current is None or not current():
            results.append({"action": action, "state": "failed", "code": "local_policy_denied"})
            continue
        if int(time.time()) >= policy["expires_at"]:
            results.append({"action": action, "state": "failed", "code": "policy_expired"})
            continue
        if action == "scan_lan":
            if opts.get("auto_discover_lan") is not True:
                results.append({"action": action, "state": "failed", "code": "local_policy_denied"})
                continue
            # Use HA's discovered config flows, no subnet guessing or address mutation.
            status, flows = await asyncio.to_thread(api, token, "GET", "config/config_entries/flow")
            results.append({"action": action, "state": "verified" if status == 200 and isinstance(flows, list) else "failed",
                            "code": "discovery_read" if status == 200 else "discovery_unavailable"})
        elif action == "reload_integrations":
            if opts.get("auto_heal_bridges") is not True:
                results.append({"action": action, "state": "failed", "code": "local_policy_denied"})
                continue
            status, entries = await asyncio.to_thread(api, token, "GET", "config/config_entries/entry")
            if status != 200 or not isinstance(entries, list):
                results.append({"action": action, "state": "failed", "code": "integration_read_unavailable"})
                continue
            allowed = scoped_entry_entities(cfg, policy.get("entity_ids", []))
            candidates = [e for e in entries if e.get("entry_id") in allowed and e.get("domain") in SAFE_RELOAD
                          and e.get("state") in {"setup_retry", "setup_error"} and not e.get("disabled_by")
                          and "reauth" not in str(e.get("reason", "")).lower()][:3]
            attempted = recovered = 0
            for entry in candidates:
                if int(time.time()) >= policy["expires_at"] or not current():
                    break
                attempted += 1
                started = time.time()
                code, _ = await asyncio.to_thread(api, token, "POST", f"config/config_entries/entry/{entry['entry_id']}/reload", {})
                if code not in (200, 201):
                    continue
                # Bounded observation after one reload. Never repeat the physical action while waiting.
                for _ in range(3):
                    await asyncio.sleep(.2)
                    check, observed_entries = await asyncio.to_thread(api, token, "GET", "config/config_entries/entry")
                    if check != 200 or not isinstance(observed_entries, list) or not any(
                            e.get("entry_id") == entry["entry_id"] and e.get("state") == "loaded" for e in observed_entries):
                        continue
                    check, states = await asyncio.to_thread(api, token, "GET", "states")
                    if check == 200 and fresh_healthy_states(states, allowed[entry["entry_id"]], started):
                        recovered += 1
                        break
            results.append({"action": action, "state": "verified" if attempted and recovered == attempted
                            else "partial" if recovered else "unknown" if attempted else "unsupported",
                            "attempted": attempted, "recovered": recovered,
                            "code": "selected_entities_reported" if recovered else "no_scoped_repair" if not attempted else "recovery_unconfirmed"})
        elif action == "permit_join":
            if opts.get("auto_heal_bridges") is not True:
                results.append({"action": action, "state": "failed", "code": "local_policy_denied"})
                continue
            results.append(await care_commissioning.open_window(directive, policy, state, cfg, token, api, journal, current))
        elif action == "optimize_zigbee_mesh":
            if opts.get("auto_heal_bridges") is not True:
                results.append({"action": action, "state": "failed", "code": "local_policy_denied"})
                continue
            results.append(await care_mesh.optimize_mesh(token, cfg, api, session, current, policy, prune_refs=None))
        elif action == "prune_dead_zigbee_routers":
            if opts.get("auto_heal_bridges") is not True:
                results.append({"action": action, "state": "failed", "code": "local_policy_denied"})
                continue
            results.append(await care_mesh.optimize_mesh(token, cfg, api, session, current, policy, prune_refs=list(directive.get("prune_refs", []))))
        else:
            results.append({"action": action, "state": "unsupported", "code": "unsupported_action"})
    return results


async def close_expired_pairing(journal: Journal, token: str, api: Callable) -> None:
    for session in journal.data["pairing"].values():
        if session.get("schema") == care_commissioning.SESSION_SCHEMA or "phase" in session:
            continue  # Includes modern tombstones after target metadata retention expires.
        if session["active_until"] <= int(time.time()) and session["state"] != "closed":
            # Closing the finite window only reduces access, even if the current policy is expired.
            a, _ = await asyncio.to_thread(api, token, "POST", "services/zha/permit", {"duration": 0})
            b, _ = await asyncio.to_thread(api, token, "POST", "services/mqtt/publish",
                {"topic": "zigbee2mqtt/bridge/request/permit_join", "payload": '{"value":false,"time":0}'})
            read, value = await asyncio.to_thread(api, token, "GET", "states/switch.zigbee2mqtt_bridge_permit_join")
            mqtt_closed = not session.get("mqtt_requested") or (read == 200 and isinstance(value, dict) and value.get("state") == "off")
            # ZHA has no independent readback here: the original bounded permit expires.
            session["state"] = "closed" if mqtt_closed and (not session.get("zha_requested") or a in (200, 201)) else "closure_unconfirmed"
            session["evidence_level"] = "reported_state" if mqtt_closed and session.get("mqtt_requested") else "bounded_expiry"
            journal.save()


def pinned_policy_key(options: dict, state: dict) -> str:
    """Read only local provisioning or the component's durable initial-pairing pin."""
    value = options.get("care_policy_public_key")
    if not value:
        trust = state.get("policy_trust")
        if trust is not None:
            try:
                parts = urlsplit(state["server_url"])
                if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                        or parts.password is not None or parts.query or parts.fragment):
                    return ""
                host = parts.hostname.lower()
                host = f"[{host}]" if ":" in host else host
                origin = "https://" + host + (f":{parts.port}" if parts.port and parts.port != 443 else "")
                if (not isinstance(trust, dict) or trust.get("schema") != "home-policy-trust/1"
                        or state.get("pairing_state") != "active"
                        or trust.get("installation_id") != state.get("installation_id")
                        or trust.get("generation") != state.get("generation")
                        or trust.get("connector_key_id") != state.get("key_id")
                        or trust.get("issuer_origin") != origin):
                    return ""
                value = trust["public_key"]
                if trust.get("key_id") != hashlib.sha256(decode(value)).hexdigest():
                    return ""
            except (ValueError, KeyError, TypeError):
                return ""
        else:
            try:
                value = Path("/care-public-key.txt").read_text("ascii").strip()
            except (OSError, UnicodeError):
                return ""
    try:
        key = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        return value if len(key) == 32 else ""
    except (ValueError, TypeError):
        return ""


def commissioning_current(agent, cfg, expected) -> bool:
    """Fresh local consent/options/binding; closure never depends on this being true."""
    try:
        options = agent.load_options()
        if options.get("auto_heal_bridges") is not True:return False
        for entry in agent.read_stored_entries(cfg).values():
            if entry.get("domain") != "iconic_home" or entry.get("disabled_by") is not None or (entry.get("options") or {}).get("writes_enabled") is not True:continue
            key = (entry.get("data") or {}).get("store_key")
            if not isinstance(key, str) or "/" in key or ".." in key:continue
            state = json.loads((cfg / ".storage" / key).read_text())["data"]
            if (state.get("pairing_state") == "active" and pinned_policy_key(options, state)
                    and all(state.get(k) == expected.get(k) for k in care_commissioning.BINDING)):
                return True
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return False


# Hub accepts 90 s ZHA observations. Reserve 30 s for clock skew and transport.
# Keep the heavier maintenance, mesh and weather scans on their own cadence.
def _coordinator_current(cached: dict[str, Any], now_mono: float) -> bool:
    edge = cached.get("commissioning")
    if not isinstance(edge, dict) or edge.get("session") is not None:
        return False
    observed = edge.get("observed_at")
    stored = cached.get("at")
    return (type(observed) is int and type(stored) in (float, int)
            and 0 <= now_mono - stored < 60.0
            and 0 <= time.time() - observed < 60.0)


def _storage_stamp(cfg: Path) -> tuple[int, int, int]:
    stamps = []
    for name in ("core.config_entries", "core.device_registry", "core.entity_registry"):
        try:
            st = (cfg / ".storage" / name).stat()
            stamps.append(st.st_mtime_ns)
        except OSError:
            stamps.append(0)
    return (stamps[0], stamps[1], stamps[2])


def _has_active_pairing(journal: Journal) -> bool:
    for row in journal.data.get("pairing", {}).values():
        if not isinstance(row, dict):
            continue
        phase = row.get("phase")
        state = row.get("state")
        if phase in {"opening", "open", "closing"} or state in {"open", "opening"}:
            return True
    return False


async def poll_entries(agent: Any, token: str, cfg: Path, session: Any, poll_cache: dict[str, Any] | None = None) -> bool:
    journal = Journal()
    if poll_cache is not None:
        poll_cache["last_status"] = None
        poll_cache["busy"] = _has_active_pairing(journal)
    for observed in list(journal.data["pairing"].values()):
        care_commissioning.observe_session(journal, cfg, observed, lambda row=observed: commissioning_current(agent, cfg, row))
    await care_commissioning.close_windows(journal, token, agent.api_call, cfg, lambda row: commissioning_current(agent, cfg, row))
    await close_expired_pairing(journal, token, agent.api_call)
    options = agent.load_options()
    for entry in agent.read_stored_entries(cfg).values():
        if entry.get("domain") != "iconic_home" or entry.get("disabled_by") is not None:
            continue
        data = entry.get("data") or {}
        store_key = data.get("store_key")
        if not isinstance(store_key, str) or "/" in store_key or ".." in store_key:
            continue
        try:
            state = json.loads((cfg / ".storage" / store_key).read_text())["data"]
            if state.get("pairing_state") != "active":
                continue
            server = str(state.get("server_url") or data.get("server_url") or "").rstrip("/")
            if not server.startswith("https://"):
                continue
            pinned = pinned_policy_key(options, state)
            local_writes = (entry.get("options") or {}).get("writes_enabled") is True
            import care_registry
            await asyncio.to_thread(care_registry.reconcile, agent.api_call, token, state, journal)
            pending = journal.pending_for(state)
            import care_maintenance
            maintenance_journal = care_maintenance.Journal()
            active_maint = any(
                isinstance(op, dict) and op.get("status") in {"running", "unknown"}
                for op in maintenance_journal.data.get("operations", {}).values()
            )
            active_work = bool(pending or active_maint or _has_active_pairing(journal))
            cache_key = (
                entry.get("entry_id"),
                store_key,
                state.get("installation_id"),
                state.get("generation"),
                state.get("selection_revision"),
                state.get("selection_hash"),
                bool(local_writes),
                bool(options.get("auto_update")),
                bool(options.get("auto_heal_bridges")),
            )
            stamp = _storage_stamp(cfg) if poll_cache is not None else None
            cached = poll_cache.get("entries", {}).get(cache_key) if poll_cache is not None else None
            now_mono = time.monotonic()
            reuse = (
                cached is not None
                and not active_work
                and cached.get("stamp") == stamp
                and 0 <= now_mono - cached["full_at"] < 600.0
            )
            if reuse:
                maintenance_edge = cached["maintenance_edge"]
                mesh_health = cached.get("mesh_health")
                env_context = cached.get("env_context")
            else:
                maintenance_edge = await asyncio.to_thread(care_maintenance.observe, agent, token, cfg, entry, state, options, maintenance_journal)
                env_context = await asyncio.to_thread(care_mesh.read_env_context, agent, token, cfg)

            if reuse and _coordinator_current(cached, time.monotonic()):
                commissioning = cached["commissioning"]
            else:
                # A new timestamp requires a fresh native read. A failed read must
                # withdraw readiness instead of reviving an old coordinator.
                started = time.monotonic()
                entries_code, live_entries = await asyncio.to_thread(agent.api_call, token, "GET", "config/config_entries/entry")
                has_loaded_zha = entries_code == 200 and isinstance(live_entries, list) and any(
                    isinstance(x, dict) and x.get("domain") == "zha" and x.get("state") == "loaded" for x in live_entries)
                zha_rows = await care_commissioning.read_zha_devices(token, session) if has_loaded_zha else None
                native_coordinator = care_commissioning.coordinator_from_native_devices(zha_rows) if zha_rows is not None else None
                commissioning = care_commissioning.edge(cfg, live_entries if entries_code == 200 else [], state, journal, native_coordinator)
                if not reuse:
                    mesh_health = care_mesh.summarize_zha_devices(zha_rows, cfg) if zha_rows is not None else None
                if poll_cache is not None:
                    poll_cache.setdefault("entries", {})[cache_key] = {
                        "at": started,
                        "full_at": cached["full_at"] if reuse else now_mono,
                        "stamp": stamp,
                        "maintenance_edge": maintenance_edge,
                        "commissioning": commissioning,
                        "mesh_health": mesh_health,
                        "env_context": env_context,
                    }
            envelope = {"protocol": SCHEMA, "addon_version": ADDON_VERSION, "supports_commands": [*CAPABILITIES, "maintenance.window.v1", "maintenance.recovery.v1"],
                        "request_id": str(uuid.uuid4()), "installation_id": state["installation_id"],
                        "generation": state["generation"], "selection_revision": state["selection_revision"],
                        "selection_hash": state["selection_hash"],
                        "care_state": {"local_writes_enabled": bool(local_writes and pinned
                                                               and options.get("auto_heal_bridges") is True)},
                        "maintenance": maintenance_edge, "commissioning": commissioning}
            if mesh_health is not None:
                envelope["mesh_health"] = mesh_health
            if env_context is not None:
                envelope["env_context"] = env_context
            applied = journal.applied_policy(state)
            application_ack = delegation_policy.ack(applied, state, "device_care")
            if application_ack is not None:
                envelope["policy_ack"] = application_ack
            if pending:
                envelope["ack"] = pending
            raw = canonical(envelope)
            headers = agent.build_signed_connector_headers(state["private_key"], agent.CONNECTOR_STATUS_PATH, raw)
            async with session.post(server + agent.CONNECTOR_STATUS_PATH, data=raw, headers=headers,
                                    allow_redirects=False, timeout=agent.aiohttp.ClientTimeout(total=8)) as response:
                if poll_cache is not None:
                    poll_cache["last_status"] = response.status
                if response.status != 200:
                    continue  # Preserve durable ACK until explicitly accepted.
                reply = await response.json(content_type=None)
            if not isinstance(reply, dict) or reply.get("request_id") != envelope["request_id"]:
                continue
            journal.acknowledge(reply, state["installation_id"])
            if reply.get("delegation_policy") is not None:
                applied = delegation_policy.verify(reply["delegation_policy"], state,
                    decode(pinned) if pinned else None, "device_care", time.time(), applied)
                journal.apply_policy(state, applied)
            window_applied = True
            if reply.get("maintenance_window") is not None:
                try:
                    await asyncio.to_thread(care_maintenance.apply_window, agent, token, state, options,
                                            maintenance_journal, reply["maintenance_window"])
                except care_maintenance.NativeApplicationPending:
                    window_applied = False  # Signed local fence persisted; native ACK remains absent.
            import care_recovery
            if await asyncio.to_thread(care_recovery.advance, agent, token, cfg, entry, state, maintenance_journal):
                continue  # Only the original native-armed recovery can progress without its new guard.
            if not window_applied:
                continue  # No new permit or ordinary care follows an unconfirmed native application.
            if reply.get("maintenance_permit") is not None:
                await asyncio.to_thread(care_maintenance.run_update, agent, token, cfg, entry, state, options,
                                        maintenance_journal, reply["maintenance_permit"])
                # Restart outcomes are reconciled on the same operation before another kind of care.
                continue
            if poll_cache is not None and any(reply.get(k) is not None for k in ("directive", "delegation_policy", "maintenance_window", "maintenance_permit")):
                poll_cache["busy"] = True
                poll_cache.get("entries", {}).pop(cache_key, None)
            directive = reply.get("directive")
            if not isinstance(directive, dict):
                continue
            record = journal.accept(directive, state["installation_id"])
            if record["state"] != "received":
                continue
            # A received ACK is posted before work begins; retain directive for next poll delivery.
            if pending is None or pending.get("id") != record["id"] or reply.get("acknowledged_state") != "received":
                continue
            try:
                policy = verify_policy(directive.get("policy"), pinned, state, directive, local_writes, int(time.time()), applied)
            except Exception:
                if "registry_command" in record:
                    care_registry.complete(journal, record, care_registry.fallback(record, "registry_policy_refused", "failed"))
                    continue
                journal.phase(record, "failed", [{"action": a, "state": "failed", "code": "policy_not_current"}
                                                for a in directive.get("actions", [])])
                continue
            journal.phase(record, "started")
            try:
                def current() -> bool:
                    # Fresh local entry and generation at each effect, not only the poll snapshot.
                    current_entries = agent.read_stored_entries(cfg)
                    live = current_entries.get(entry.get("entry_id"))
                    if not live or live.get("disabled_by") is not None or (live.get("options") or {}).get("writes_enabled") is not True:
                        return False
                    try:
                        latest = json.loads((cfg / ".storage" / store_key).read_text())["data"]
                        return latest.get("pairing_state") == "active" and all(
                            latest.get(k) == state.get(k) for k in (
                                "installation_id", "generation", "selection_revision", "selection_hash"))
                    except (OSError, ValueError, KeyError):
                        return False
                if directive.get("actions") == ["registry_curation"]:
                    await asyncio.to_thread(care_registry.execute, directive, state, pinned, local_writes,
                                            current, agent.api_call, token, journal, record)
                    continue
                results = await execute_actions(directive, policy, state, cfg, token, agent.api_call, journal, record, options, current, session=session)
                if poll_cache is not None:
                    poll_cache.get("entries", {}).pop(cache_key, None)
                states = {r["state"] for r in results}
                result = "verified" if states == {"verified"} else "partial" if "verified" in states or "partial" in states \
                         else "unknown" if "unknown" in states else "unsupported" if states == {"unsupported"} else "failed"
                journal.phase(record, result, results)
            except Exception:
                if "registry_command" in record:
                    care_registry.complete(journal, record, care_registry.fallback(record, "registry_execution_unknown"))
                    continue
                journal.phase(record, "unknown", [{"action": a, "state": "unknown", "code": "execution_interrupted"}
                                                 for a in directive["actions"]])
        except Exception:
            # Includes transport timeout/disconnect; durable outbox remains intact.
            # Redacted log: names, credentials, addresses and full exception text stay local.
            if poll_cache is not None and poll_cache.get("last_status") is None:
                poll_cache["last_status"] = "error"
            print("[Iconic Home Care] Channel requires reconciliation.", flush=True)
    return False
