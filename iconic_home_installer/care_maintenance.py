"""Owner-window adapter. Recovery is confined to the separately armed, exact profile."""
from __future__ import annotations
import base64
import fcntl
import hashlib
import json
import shutil
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
import software_maintenance as policy
from care_runtime import atomic, canonical, decode, pinned_policy_key
from care_update import UPDATE_LOCK
import care_bootstrap
from care_version import ADDON_VERSION

JOURNAL = Path("/data/software_maintenance.json")
MANIFEST = Path("/release-manifest.json")
PUBLIC_KEY = Path("/release-public-key.txt")
ARCHIVE = Path("/integration.tar.gz")
LOCK = UPDATE_LOCK
PATH = "services/iconic_home/software_maintenance?return_response"


class NativeApplicationPending(ValueError):
    """The signed local fence is durable; the native application is unconfirmed."""


def candidate(manifest=MANIFEST, public_key=PUBLIC_KEY) -> tuple[dict, str]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    envelope = json.loads(manifest.read_text())
    public_text = public_key.read_text().strip()
    public = decode(public_text)
    payload = envelope["payload"]
    if (len(public) != 32 or envelope["key_id"] != hashlib.sha256(public).hexdigest()
            or payload.get("schema") != "iconic-home-release/1"
            or not isinstance(payload.get("version"), str) or not policy.VERSION.fullmatch(payload["version"])
            or not isinstance(payload.get("files"), dict) or not payload["files"] or len(payload["files"]) > 256):
        raise ValueError("release_manifest_invalid")
    Ed25519PublicKey.from_public_bytes(public).verify(decode(envelope["signature"]),
        b"helpdraft.iconic-home.release/1\n" + canonical(payload))
    return envelope, public_text


class Journal:
    def __init__(self, path=JOURNAL):
        self.path = path
        self.data = json.loads(path.read_text()) if path.exists() else {"schema": "home-software-maintenance-local/1", "windows": {}, "operations": {}}
        if (not isinstance(self.data, dict) or self.data.get("schema") != "home-software-maintenance-local/1"
                or not isinstance(self.data.get("windows"), dict) or not isinstance(self.data.get("operations"), dict)):
            raise ValueError("maintenance_journal_invalid")

    def save(self):
        atomic(self.path, self.data)

    @staticmethod
    def binding(state):
        return state["installation_id"] + "|" + str(state["generation"])

    def cache(self, state):
        return self.data["windows"].get(self.binding(state))

    def apply(self, state, cache):
        key = self.binding(state)
        old = self.data["windows"].get(key)
        self.data["windows"][key] = cache
        try:
            self.save()
        except Exception:
            if old is None:
                self.data["windows"].pop(key, None)
            else:
                self.data["windows"][key] = old
            raise

    def operation(self, state, window_id):
        return self.data["operations"].get(self.binding(state) + "|" + window_id)

    def start(self, state, permit, boot_id):
        key = self.binding(state) + "|" + permit["window_id"]
        old = self.data["operations"].get(key)
        if old is not None:
            if old.get("status") == "deferred" and old.get("dispatched") is False:
                old.update(status="running", at=int(time.time()), initial_boot_id=boot_id)
                self.save()
            return old
        # A bounded window expires within 24h; preserve 30d of outcomes for reconciliation.
        now = int(time.time())
        self.data["operations"] = {k: v for k, v in self.data["operations"].items()
            if v.get("at", 0) > now - 2592000}
        if len(self.data["operations"]) >= 100:
            raise ValueError("maintenance_journal_full")
        record = {"schema": "home-software-maintenance-result/1", "window_id": permit["window_id"],
                  "revision": permit["revision"], "release_id": permit["release_id"], "from_version": permit["from_version"],
                  "to_version": permit["version"], "status": "running", "version_after": None, "boot_id": None,
                  "initial_boot_id": boot_id, "at": now, "dispatched": False, "rollback_dispatched": False}
        self.data["operations"][key] = record
        self.save()
        return record

    @staticmethod
    def receipt(record):
        result = {k: record[k] for k in ("schema", "window_id", "revision", "release_id", "status", "version_after", "boot_id", "at")}
        if "recovery" in record and result["status"] in {"verified", "rolled_back"}:
            authority = record.get("recovery") or {}
            grant = authority.get("grant") or {}
            p = grant.get("payload") or {}
            seconds, samples = record.get("health_seconds"), record.get("health_samples")
            if (p.get("profile") == policy.RECOVERY_PROFILE and p.get("grant_id")
                    and type(seconds) is int and policy.HEALTH_SECONDS <= seconds <= 86400
                    and type(samples) is int and 5 <= samples <= 100000
                    and record.get("recovery_phase") == result["status"]):
                result["recovery"] = {"schema": "home-software-maintenance-recovery-evidence/1",
                    "profile": policy.RECOVERY_PROFILE, "grant_id": p["grant_id"],
                    "grant_sha256": hashlib.sha256(canonical(grant)).hexdigest(),
                    "health_seconds": seconds, "health_samples": samples}
            else:
                # An older Care observer may have written a weaker terminal result.
                # Only the current native health path may settle this new profile.
                result.update(status="unknown", version_after=None, boot_id=None)
        return result


def native(agent, token, state, operation, **extra):
    code, response = agent.api_call(token, "POST", PATH,
        {"operation": operation, "installation_id": state["installation_id"], **extra})
    if code not in (200, 201) or not isinstance(response, dict) or not isinstance(response.get("service_response"), dict):
        raise ValueError("native_maintenance_unavailable")
    return response["service_response"]


def disk_version(cfg):
    try:
        version = json.loads((cfg / "custom_components/iconic_home/manifest.json").read_text())["version"]
        return version if isinstance(version, str) and policy.VERSION.fullmatch(version) else "0.0.0"
    except (OSError, ValueError, KeyError):
        return "0.0.0"


def live_entry(agent, cfg, entry, state):
    entries = [e for e in agent.read_stored_entries(cfg).values()
               if e.get("domain") == "iconic_home" and e.get("disabled_by") is None]
    if len(entries) != 1 or entries[0].get("entry_id") != entry.get("entry_id"):
        return False
    if (entries[0].get("options") or {}).get("writes_enabled") is not True:
        return False
    key = (entries[0].get("data") or {}).get("store_key")
    if not isinstance(key, str) or "/" in key or ".." in key:
        return False
    try:
        current = json.loads((cfg / ".storage" / key).read_text())["data"]
        return policy.bound(current, state) and current.get("pairing_state") == "active"
    except (OSError, ValueError, KeyError):
        return False


def observe(agent, token, cfg, entry, state, options, journal):
    destination = cfg / "custom_components/iconic_home"
    if care_bootstrap.blocked(destination):
        try:
            care_bootstrap.observe_loaded(agent, token, cfg, entry, state)
        except Exception:
            pass  # An unavailable old runtime never proves manual activation.
    try:
        release, _ = candidate()
        release_id = hashlib.sha256(canonical(release["payload"])).hexdigest()
    except Exception:
        release_id = None
    bootstrap_pending = care_bootstrap.blocked(destination)
    local = bool(not bootstrap_pending and options.get("auto_update") is True and live_entry(agent, cfg, entry, state)
                 and pinned_policy_key(options, state))
    result = {"schema": "home-software-maintenance-edge/1", "supported": False, "ready": False,
              "code": "update_required", "auto_update": local, "version": disk_version(cfg),
              "release_id": release_id, "boot_id": None, "recovery_capable": False}
    if bootstrap_pending:
        result.update(code="update_required", version=care_bootstrap.pending_version(destination))
        return result  # Disk staging alone is not a loaded component or a restart grant.
    if not local and journal.cache(state) is None:
        result["code"] = "local_updates_disabled"
        return result  # No maintenance request/ACK exists; no HA call is needed.
    try:
        observed = native(agent, token, state, "status")
        if (type(observed.get("supported")) is not bool or type(observed.get("ready")) is not bool
                or not isinstance(observed.get("version"), str) or not policy.VERSION.fullmatch(observed["version"])
                or not isinstance(observed.get("boot_id"), str) or str(uuid.UUID(observed["boot_id"])) != observed["boot_id"]):
            raise ValueError("native_status_invalid")
        result.update({k: observed[k] for k in ("supported", "ready", "code", "version", "boot_id")})
        result["recovery_capable"] = observed.get("recovery_capable") is True
        result["ready"] = result["ready"] and local
        if not local:
            result["code"] = "local_updates_disabled"
        cache = journal.cache(state)
        expected = policy.application(cache, state)
        if expected is not None and cache.get("native_applied", True) and observed.get("application") == expected:
            result["application"] = expected
        if cache is not None:
            record = journal.operation(state, cache["payload"]["window_id"])
            if record is not None:
                # A loaded target version with a new native instance is genuine component readback.
                if ("recovery" not in record and record["status"] in {"running", "unknown"} and record.get("dispatched")
                        and observed["supported"] and observed["boot_id"] != record["initial_boot_id"]
                        and observed["version"] == record["to_version"] and disk_version(cfg) == record["to_version"]):
                    record.update(status="verified", version_after=observed["version"], boot_id=observed["boot_id"], at=int(time.time()))
                    journal.save()
                elif "recovery" not in record and record["status"] == "running":
                    # The before-dispatch journal barrier distinguishes a safe deferral from uncertainty.
                    record.update(status="unknown" if record.get("dispatched") else "deferred", at=int(time.time()))
                    journal.save()
                result["execution"] = journal.receipt(record)
    except Exception:
        pass
    # A missing new component must not erase the durable operation from the signed status channel.
    candidates = [record for key, record in journal.data["operations"].items()
                  if key.startswith(journal.binding(state) + "|") and "recovery" in record]
    if candidates:
        record = max(candidates, key=lambda row: row.get("at", 0))
        if record["status"] not in {"verified", "rolled_back"} or (result.get("version") == record.get("version_after")
                and result.get("boot_id") == record.get("boot_id")):
            result["execution"] = journal.receipt(record)
    return result


def apply_window(agent, token, state, options, journal, envelope):
    key = pinned_policy_key(options, state)
    cache = policy.verify_window(envelope, state, decode(key) if key else None, time.time(), journal.cache(state))
    # Local revocation/replacement is durable even when the broken component cannot ACK it.
    # This local cache is authority fencing, never a claim of native application.
    prior = journal.cache(state)
    if prior is None or prior.get("policy_sha256") != cache["policy_sha256"]:
        journal.apply(state, dict(cache, native_applied=False))
    try:
        response = native(agent, token, state, "apply", window=envelope)
        ack = response.get("application")
        expected = policy.application(cache, state)
        if (not isinstance(ack, dict) or set(ack) != set(expected)
                or any(ack[k] != expected[k] for k in expected if k != "applied_at")
                or type(ack.get("applied_at")) is not int
                or not cache["payload"]["issued_at"] - 2 <= ack["applied_at"] < cache["payload"]["expires_at"]
                or ack["applied_at"] > time.time() + 2):
            raise ValueError("maintenance_application_unconfirmed")
    except Exception:
        # Only this typed case may continue to reconcile an already armed recovery.
        # Signature, binding and durable-cache failures above still abort the poll.
        raise NativeApplicationPending("native_maintenance_unavailable") from None
    cache = dict(cache, applied_at=ack["applied_at"], native_applied=True)
    journal.apply(state, cache)  # Only then may observe() send the native application ACK.


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Adapter:
    def __init__(self, agent, token, cfg, entry, state, journal, record, envelope):
        self.agent, self.token, self.cfg, self.entry, self.state = agent, token, cfg, entry, state
        self.journal, self.record, self.envelope = journal, record, envelope
        self.prepared = None
        self.phase = "install"

    def current(self):
        options = self.agent.load_options()
        return (not care_bootstrap.blocked(self.cfg / "custom_components/iconic_home")
                and options.get("auto_update") is True and live_entry(self.agent, self.cfg, self.entry, self.state))

    def refresh_permit(self):
        # The same authenticated channel rechecks current owner consent and revocation.
        server = self.state["server_url"].rstrip("/")
        parts = urlsplit(server)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("maintenance_origin")
        edge = native(self.agent, self.token, self.state, "status")
        body = {"protocol": "ha-care/2", "addon_version": ADDON_VERSION, "supports_commands": ["ha-care/2", "maintenance.window.v1"],
                "request_id": str(uuid.uuid4()), **{k: self.state[k] for k in policy.BINDING},
                "maintenance": {"schema": "home-software-maintenance-edge/1", "auto_update": self.current(),
                                "release_id": self.record["release_id"],
                                **{k: edge[k] for k in ("supported", "ready", "code", "version", "boot_id")}}}
        application = policy.application(self.journal.cache(self.state), self.state)
        if application is not None and edge.get("application") == application:
            body["maintenance"]["application"] = application
        raw = canonical(body)
        headers = self.agent.build_signed_connector_headers(self.state["private_key"], self.agent.CONNECTOR_STATUS_PATH, raw)
        request = Request(server + self.agent.CONNECTOR_STATUS_PATH, data=raw, headers=headers, method="POST")
        with build_opener(_NoRedirect).open(request, timeout=8) as response:
            reply = json.load(response)
        if not isinstance(reply, dict) or reply.get("request_id") != body["request_id"]:
            raise ValueError("maintenance_reply")
        if reply.get("maintenance_window") is not None:
            apply_window(self.agent, self.token, self.state, self.agent.load_options(), self.journal, reply["maintenance_window"])
        self.envelope = reply.get("maintenance_permit")

    def allowed(self):
        if not self.current():
            return False
        wanted = "rollback" if self.record.get("dispatched") and disk_version(self.cfg) == self.record["from_version"] else "install"
        try:
            if wanted != self.phase:
                self.phase = wanted
                self.prepared = None
                self.refresh_permit()
            key = pinned_policy_key(self.agent.load_options(), self.state)
            permit = policy.verify_permit(self.envelope, self.state, decode(key) if key else None,
                                          self.journal.cache(self.state), time.time())
            if self.prepared is None:
                self.prepared = native(self.agent, self.token, self.state, "prepare", permit=self.envelope, phase=self.phase)
            return (self.prepared.get("window_id") == permit["window_id"]
                    and self.prepared.get("revision") == permit["revision"] and self.prepared.get("phase") == self.phase
                    and self.prepared.get("expires_at", 0) > time.time() and isinstance(self.prepared.get("ticket"), str))
        except Exception:
            return False

    def restart(self):
        from care_update import DispatchUnknown
        if not self.allowed():
            return False
        self.record["rollback_dispatched" if self.phase == "rollback" else "dispatched"] = True
        self.record["at"] = int(time.time())
        self.journal.save()  # A lost response cannot send this effect again.
        try:
            result = native(self.agent, self.token, self.state, "restart", permit=self.envelope,
                            phase=self.phase, ticket=self.prepared["ticket"])
            if result.get("state") != "dispatched" or result.get("window_id") != self.record["window_id"]:
                raise ValueError("maintenance_dispatch_unconfirmed")
        except Exception:
            raise DispatchUnknown() from None
        return True

    def health(self):
        target = self.record["to_version"] if self.phase == "install" else self.record["from_version"]
        before = self.prepared.get("boot_id") if self.prepared else None
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                result = native(self.agent, self.token, self.state, "status")
                code, entries = self.agent.api_call(self.token, "GET", "config/config_entries/entry")
                active = [e for e in entries if e.get("domain") == "iconic_home" and not e.get("disabled_by")] if isinstance(entries, list) else []
                if (code == 200 and len(active) == 1 and active[0].get("state") == "loaded"
                        and result.get("supported") is True and result.get("version") == target
                        and isinstance(result.get("boot_id"), str) and result["boot_id"] != before
                        and disk_version(self.cfg) == target):
                    self.record.update(version_after=target, boot_id=result["boot_id"])
                    return True
            except Exception:
                pass
            time.sleep(.5)
        return False


def run_update(agent, token, cfg, entry, state, options, journal, envelope):
    from care_update import extract_bundle, verify_release, install
    key = pinned_policy_key(options, state)
    permit = policy.verify_permit(envelope, state, decode(key) if key else None, journal.cache(state), time.time())
    release, public = candidate()
    if (hashlib.sha256(canonical(release["payload"])).hexdigest() != permit["release_id"]
            or release["key_id"] != permit["release_key_id"] or release["payload"]["version"] != permit["version"]):
        raise ValueError("maintenance_release_mismatch")
    prior = journal.operation(state, permit["window_id"])
    if prior is not None and not (prior.get("status") == "deferred" and prior.get("dispatched") is False):
        return  # Reconciliation uses readback, never repeats a dispatched updater.
    if (care_bootstrap.blocked(cfg / "custom_components/iconic_home")
            or options.get("auto_update") is not True or not live_entry(agent, cfg, entry, state)):
        return
    destination = cfg / "custom_components/iconic_home"
    if disk_version(cfg) != permit["from_version"] or not destination.is_dir():
        return  # First installation and legacy bootstrap stage only; they never restart HA.
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with LOCK.open("a+") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        if care_bootstrap.blocked(destination):
            return
        if shutil.disk_usage(destination.parent).free < 32000000:
            return
        observed = native(agent, token, state, "status")
        if observed.get("ready") is not True:
            return
        with tempfile.TemporaryDirectory(prefix=".iconic-home-candidate-", dir=destination.parent) as temp:
            stage = Path(temp) / "iconic_home"
            extract_bundle(ARCHIVE, stage)
            verify_release(stage, release, public, permit["version"])
            record = journal.start(state, permit, observed.get("boot_id"))
            if "recovery" in permit:
                import care_recovery
                try:
                    care_recovery.start(agent, token, cfg, entry, state, journal, record, envelope, stage, release, public)
                except Exception:
                    record.update(status="unknown", at=int(time.time()))
                    journal.save()
                return  # The existing poll performs probation and the single original recovery grant.
            adapter = Adapter(agent, token, cfg, entry, state, journal, record, envelope)
            try:
                result = install(stage, destination, permit["version"], release, public, True,
                                 adapter.health, adapter.restart, adapter.allowed)
                outcome = {"verified": "verified", "rolled_back": "rolled_back",
                           "deferred_maintenance": "deferred", "unchanged": "deferred",
                           "blocked": "failed", "failed": "failed"}.get(result, "unknown")
                record.update(status=outcome, at=int(time.time()))
                journal.save()
            except Exception:
                record.update(status="unknown", at=int(time.time()))
                journal.save()
