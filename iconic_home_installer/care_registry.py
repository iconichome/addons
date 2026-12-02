"""Registry dispatch and read-only reconciliation on the existing Care journal."""
from __future__ import annotations
import time
import registry_policy as policy
from care_runtime import decode

ENDPOINT = "services/iconic_home/registry_curation?return_response"


def native(api, token, state, operation, **extra):
    code, response = api(token, "POST", ENDPOINT,
                         {"operation": operation, "installation_id": state["installation_id"], **extra})
    if code not in (200, 201) or not isinstance(response, dict) or not isinstance(response.get("service_response"), dict):
        raise ValueError("registry_native_unavailable")
    return response["service_response"]


def fallback(record, code, status="unknown"):
    command = record["registry_command"]
    return {"schema": "home-registry-result/1", "operation_id": record["id"],
            "preview_hash": command["preview_hash"], "status": status, "code": code, "evidence_level": "none",
            "members": [{"entity_id": c["entity_id"], "field": c["field"],
                         "status": "unknown" if status == "unknown" else "conflict"} for c in command["changes"]]}


def valid(result, record):
    if not isinstance(result, dict) or set(result) != {
            "schema", "operation_id", "preview_hash", "status", "code", "evidence_level", "members"}:
        raise ValueError("registry_result_invalid")
    if result["schema"] != "home-registry-result/1" or result["operation_id"] != record["id"] \
            or result["preview_hash"] != record["registry_command"]["preview_hash"] \
            or result["status"] not in policy.STATES - {"queued", "received", "started"}:
        raise ValueError("registry_result_invalid")
    expected = {(c["entity_id"], c["field"]) for c in record["registry_command"]["changes"]}
    if not isinstance(result["members"], list) or len(result["members"]) != len(expected) or {
            (r.get("entity_id"), r.get("field")) for r in result["members"] if isinstance(r, dict)} != expected:
        raise ValueError("registry_result_invalid")
    return result


def complete(journal, record, result):
    result = valid(result, record)
    record["registry_result"] = result
    journal.phase(record, result["status"], [{"action": "registry_curation", "state": result["status"], "code": result["code"]}])


def execute(directive, state, pinned, local_writes, current, api, token, journal, record):
    if not local_writes or not current():
        complete(journal, record, fallback(record, "registry_scope_changed", "failed"))
        return
    try:
        command = policy.verify(directive.get("registry_command"), state, decode(pinned), time.time())
        if command["operation_id"] != directive["id"] or directive["actions"] != ["registry_curation"]:
            raise ValueError("registry_invalid")
    except Exception:
        complete(journal, record, fallback(record, "registry_policy_refused", "failed"))
        return
    # The common journal already persisted started. A missing reply never issues execute again.
    try:
        result = native(api, token, state, "execute", command=directive["registry_command"]).get("result")
        complete(journal, record, valid(result, record))
    except Exception:
        complete(journal, record, fallback(record, "registry_execution_unknown"))


def reconcile(api, token, state, journal):
    count = 0
    for record in journal.data["operations"].values():
        command = record.get("registry_command")
        if not isinstance(command, dict) or record["installation_id"] != state.get("installation_id"):
            continue
        if any(command.get(k) != state.get(k) for k in policy.BINDING):
            continue
        if record["state"] not in {"started", "applied_pending_persistence", "unknown", "partial"}:
            continue
        now = time.time()
        if now - record.get("registry_checked_at", 0) < 30:
            continue
        record["registry_checked_at"] = now
        count += 1
        try:
            result = native(api, token, state, "status", operation_id=record["id"]).get("result")
            if result is None:
                result = fallback(record, "registry_execution_unknown")
            result = valid(result, record)
            if result != record.get("registry_result"):
                complete(journal, record, result)
        except Exception:
            if "registry_result" not in record:
                complete(journal, record, fallback(record, "registry_execution_unknown"))
        if count >= 3:
            break
