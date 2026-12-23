"""FastAPI application connecting the single-file demo UI to Databricks."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.data_source import (
    connect_databricks,
    fetch_live_dataset,
    get_mock_dataset,
    json_safe,
    load_dataset,
    reset_mock_dataset,
    replace_mock_dataset,
    row_dicts,
)
from backend.report import router as report_router
from backend.verify import router as verify_router
from shared.hash_chain import compute_hash, normalize_ts, verify_chain

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Governance Hybrid Demo API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(verify_router)
app.include_router(report_router)


class ViolationAction(BaseModel):
    decision: Literal["confirmed", "false_positive"] | None = None
    unlock: bool = False
    admin_id: str = "sec_admin"
    lock: bool = False
    reason: str = ""


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    mode: Literal["shadow", "active"] | None = None


class PiiViewRequest(BaseModel):
    actor_id: Literal["ds01", "mle02"]
    event_ts: datetime
    row_count: int = Field(default=120, ge=1, le=10000)
    resource_id: str = "tbl_khach_hang"
    offhours: bool = False


def _utc(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    text = str(value).replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _status_is_open(value: Any) -> bool:
    return str(value or "").lower() not in {"confirmed", "false_positive", "false positive", "đã xác nhận", "đã xử lý", "resolved", "unlocked"}


def _severity_is_high(value: Any) -> bool:
    return str(value or "").lower() in {"high", "cao", "critical"}


def _violation_for_ui(row: dict[str, Any]) -> dict[str, Any]:
    row = json_safe(row)
    item_id = row.get("violation_id") or row.get("id") or ""
    rule_id = row.get("rule_id") or row.get("rule") or ""
    severity = row.get("severity", "Trung bình")
    status_raw = str(row.get("status", "Chờ xử lý"))
    status_map = {"open": "Chờ xử lý", "pending": "Chờ xử lý", "pending_approval": "Chờ duyệt khóa", "confirmed": "Đã xác nhận", "false_positive": "False positive"}
    status = status_map.get(status_raw.lower(), status_raw)
    event_ids = row.get("event_ids", [])
    if isinstance(event_ids, str):
        try:
            event_ids = json.loads(event_ids)
        except json.JSONDecodeError:
            event_ids = [event_ids] if event_ids else []
    action_taken = row.get("action_taken") or row.get("actionTaken") or ""
    return {
        **row,
        "id": item_id,
        "rule": rule_id,
        "ruleName": row.get("rule_name") or row.get("ruleName") or rule_id,
        "actor": row.get("actor_id") or row.get("actor") or "unknown",
        "vid": row.get("vid") or "",
        "email": row.get("email") or "",
        "severity": "Cao" if _severity_is_high(severity) else ("Trung bình" if str(severity).lower() in {"medium", "trung bình"} else severity),
        "status": status,
        "locked": bool(row.get("locked", False)),
        "needsApproval": status == "Chờ duyệt khóa" or bool(row.get("needs_approval", False)),
        "actionTaken": action_taken,
        "ts": row.get("ts"),
        "timeline": row.get("timeline", [action_taken] if action_taken else []),
        "event_ids": event_ids,
    }


def _summary(dataset: dict[str, Any]) -> dict[str, int]:
    today = datetime.now(timezone.utc).date()
    violations = dataset.get("violations", [])
    today_rows = [row for row in violations if (_utc(row.get("ts")) or datetime.min.replace(tzinfo=timezone.utc)).date() == today]
    items = [_violation_for_ui(row) for row in violations]
    high_open = sum(1 for row in items if _severity_is_high(row.get("severity")) and _status_is_open(row.get("status")))
    now = datetime.now(timezone.utc)
    locked_count = sum(1 for row in dataset.get("suspended_users", []) if row.get("unlocked_by") is None and (_utc(row.get("expires_at")) or now) > now)
    return {"today": len(today_rows), "high_open": high_open, "locked_count": locked_count}


def _append_event(cursor: Any, actor_id: str, action: str, resource_id: str, context: dict[str, Any] | None = None, result: str = "success") -> dict[str, Any]:
    cursor.execute("SELECT ts, hash FROM governance_demo.audit.audit_bronze ORDER BY ts DESC, id DESC LIMIT 1")
    latest = cursor.fetchone()
    prev_hash = latest[1] if latest else "GENESIS"
    event_time = datetime.now(timezone.utc).replace(microsecond=0)
    if latest and latest[0] is not None:
        latest_time = _utc(latest[0])
        if latest_time and event_time <= latest_time:
            event_time = latest_time + timedelta(seconds=1)
    event: dict[str, Any] = {
        "id": f"evt-{uuid.uuid4().hex[:16]}",
        "ts": normalize_ts(event_time),
        "actor_id": actor_id,
        "action": action,
        "resource_id": resource_id,
        "pii_fields": [],
        "row_count": 0,
        "result": result,
        "prev_hash": prev_hash,
    }
    event["hash"] = compute_hash(event, prev_hash)
    cursor.execute(
        "INSERT INTO governance_demo.audit.audit_bronze "
        "(id, ts, actor_id, actor_roles, action, resource_id, pii_fields, row_count, context, result, prev_hash, hash) "
        "VALUES (?, to_timestamp(?), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (event["id"], event["ts"], actor_id, "security_admin", action, resource_id, "[]", 0,
         json.dumps(context or {}, ensure_ascii=False), result, prev_hash, event["hash"]),
    )
    return event


def _mutate_mock_action(dataset: dict[str, Any], violation_id: str, action: ViolationAction) -> dict[str, Any]:
    row = next((item for item in dataset["violations"] if (item.get("violation_id") or item.get("id")) == violation_id), None)
    if row is None:
        raise HTTPException(status_code=404, detail="Violation not found in mock data")
    if action.decision:
        row["status"] = action.decision
    if action.lock:
        row["status"] = action.decision or "confirmed"
        locked_at = datetime.now(timezone.utc).replace(microsecond=0)
        dataset["suspended_users"].append({"actor_id": row.get("actor_id"), "reason": action.reason, "locked_at": locked_at.isoformat(), "expires_at": (locked_at + timedelta(hours=4)).isoformat(), "unlocked_by": None})
    if action.unlock:
        for suspended in dataset["suspended_users"]:
            if suspended.get("actor_id") == row.get("actor_id") and suspended.get("unlocked_by") is None:
                suspended["unlocked_by"] = action.admin_id
        row["locked"] = False
        row["status"] = "unlocked"
    return row


@app.get("/api/health")
def health() -> dict[str, Any]:
    try:
        with connect_databricks() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return {"status": "ok", "databricks_connected": True, "source": "databricks"}
    except Exception as exc:
        logger.info("Databricks health check unavailable: %s", type(exc).__name__)
        return {"status": "ok", "databricks_connected": False, "source": "mock_fallback"}


@app.get("/api/violations")
def get_violations() -> dict[str, Any]:
    dataset = load_dataset()
    active_actors = {
        row.get("actor_id") for row in dataset.get("suspended_users", [])
        if row.get("unlocked_by") is None and (_utc(row.get("expires_at")) or datetime.min.replace(tzinfo=timezone.utc)) > datetime.now(timezone.utc)
    }
    items = [_violation_for_ui(row) for row in dataset.get("violations", [])]
    for item in items:
        item["locked"] = item.get("actor") in active_actors or bool(item.get("locked"))
    return {
        "summary": _summary(dataset),
        "items": items,
        "source": dataset.get("source", "mock_fallback"),
    }


@app.post("/api/demo/pii-view")
def demo_pii_view(request: PiiViewRequest) -> dict[str, Any]:
    event_ts = request.event_ts.astimezone(timezone.utc)
    violation_id = f"V-{uuid.uuid4().hex[:8].upper()}"

    def live() -> dict[str, Any]:
        with connect_databricks() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM governance_demo.audit.suspended_users WHERE actor_id = ? AND unlocked_by IS NULL AND expires_at > current_timestamp()", (request.actor_id,))
                denied = int(cur.fetchone()[0]) > 0
                event = _append_event(cur, request.actor_id, "pii.view", request.resource_id, {"simulated": True, "simulated_ts": normalize_ts(event_ts)}, "denied" if denied else "success")
                violation = None
                if not denied and request.offhours:
                    cur.execute(
                        "INSERT INTO governance_demo.audit.violations (violation_id, ts, rule_id, rule_name, severity, actor_id, event_ids, action_taken, status, ai_explanation) "
                        "VALUES (?, to_timestamp(?), ?, ?, ?, ?, ?, ?, ?, ?)",
                        (violation_id, event["ts"], "R-PII-OFFHOURS", "PII ngoài giờ", "medium", request.actor_id,
                         json.dumps([event["id"]]), "Cảnh báo #gov-alerts", "open", "PII access occurred outside the allowed window."),
                    )
                    violation = {"violation_id": violation_id, "rule_id": "R-PII-OFFHOURS", "severity": "medium", "event_ids": [event["id"]]}
        return {"denied": denied, "event": event, "violation": violation}

    try:
        return {**live(), "source": "databricks"}
    except Exception as exc:
        logger.warning("PII view using mock fallback: %s", type(exc).__name__)
        dataset = get_mock_dataset()
        denied = any(row.get("actor_id") == request.actor_id and row.get("unlocked_by") is None and (_utc(row.get("expires_at")) or datetime.min.replace(tzinfo=timezone.utc)) > datetime.now(timezone.utc) for row in dataset["suspended_users"])
        previous = dataset["events"][-1]["hash"] if dataset["events"] else "GENESIS"
        event = {"id": f"evt-{uuid.uuid4().hex[:16]}", "ts": normalize_ts(datetime.now(timezone.utc)), "actor_id": request.actor_id, "actor_roles": "ds" if request.actor_id == "ds01" else "mle", "action": "pii.view", "resource_id": request.resource_id, "pii_fields": ["full_name", "phone"], "row_count": request.row_count, "context": json.dumps({"simulated": True, "simulated_ts": normalize_ts(event_ts)}), "result": "denied" if denied else "success", "prev_hash": previous}
        event["hash"] = compute_hash(event, previous)
        dataset["events"].append(event)
        violation = None
        if not denied and request.offhours:
            violation = {"violation_id": violation_id, "ts": event["ts"], "rule_id": "R-PII-OFFHOURS", "rule_name": "PII ngoài giờ", "severity": "medium", "actor_id": request.actor_id, "event_ids": json.dumps([event["id"]]), "action_taken": "Cảnh báo #gov-alerts", "status": "open", "ai_explanation": "Mock demo event"}
            dataset["violations"].append(violation)
        replace_mock_dataset(dataset)
        return {"denied": denied, "event": event, "violation": violation, "source": "mock_fallback"}
@app.post("/api/violations/{violation_id}/action")
def violation_action(violation_id: str, action: ViolationAction) -> dict[str, Any]:
    def live() -> dict[str, Any]:
        with connect_databricks() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT actor_id FROM governance_demo.audit.violations WHERE violation_id = ?", (violation_id,))
                found = cur.fetchone()
                if not found:
                    raise HTTPException(status_code=404, detail="Violation not found")
                actor_id = str(found[0])
                if action.decision:
                    cur.execute("UPDATE governance_demo.audit.violations SET status = ?, action_taken = ? WHERE violation_id = ?", (action.decision, action.reason or action.decision, violation_id))
                if action.lock:
                    cur.execute("UPDATE governance_demo.audit.violations SET status = ?, action_taken = ? WHERE violation_id = ?", (action.decision or "confirmed", action.reason or "Sensitive access locked · TTL 4h", violation_id))
                    cur.execute("INSERT INTO governance_demo.audit.suspended_users (actor_id, reason, locked_at, expires_at, unlocked_by) VALUES (?, ?, current_timestamp(), current_timestamp() + INTERVAL 4 HOURS, NULL)", (actor_id, action.reason or f"Approval for {violation_id}"))
                if action.unlock:
                    cur.execute("UPDATE governance_demo.audit.suspended_users SET unlocked_by = ? WHERE actor_id = ? AND unlocked_by IS NULL AND expires_at > current_timestamp()", (action.admin_id, actor_id))
                    cur.execute("UPDATE governance_demo.audit.violations SET status = 'unlocked', action_taken = 'Sensitive access unlocked by ' || ? WHERE violation_id = ?", (action.admin_id, violation_id))
                ev = _append_event(cur, action.admin_id, "governance.violation.action", violation_id, {"decision": action.decision, "unlock": action.unlock, "lock": action.lock})
        return {"violation_id": violation_id, "event_id": ev["id"]}

    try:
        result = live()
        return {**result, "source": "databricks"}
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Violation action using mock fallback: %s", type(exc).__name__)
        dataset = get_mock_dataset()
        row = _mutate_mock_action(dataset, violation_id, action)
        replace_mock_dataset(dataset)
        return {"violation_id": violation_id, "item": _violation_for_ui(row), "source": "mock_fallback"}


@app.get("/api/rules")
def get_rules() -> dict[str, Any]:
    dataset = load_dataset()
    return {"items": [json_safe(row) for row in dataset.get("rules", [])], "source": dataset.get("source", "mock_fallback")}


@app.patch("/api/rules/{rule_id}/update")
def update_rule(rule_id: str, update: RuleUpdate) -> dict[str, Any]:
    fields = update.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(status_code=422, detail="Provide enabled and/or mode")
    assignments: list[str] = []
    values: list[Any] = []
    if "enabled" in fields:
        assignments.append("enabled = ?")
        values.append(fields["enabled"])
    if "mode" in fields:
        assignments.append("mode = ?")
        values.append(fields["mode"])

    def live() -> dict[str, Any]:
        with connect_databricks() as conn:
            with conn.cursor() as cur:
                cur.execute(f"UPDATE governance_demo.audit.rule_config SET {', '.join(assignments)} WHERE rule_id = ?", (*values, rule_id))
                cur.execute("SELECT rule_id, name, enabled, mode, severity, condition_json, actions FROM governance_demo.audit.rule_config WHERE rule_id = ?", (rule_id,))
                found = row_dicts(cur)
                if not found:
                    raise HTTPException(status_code=404, detail="Rule not found")
                ev = _append_event(cur, "sec_admin", "rule.update", rule_id, fields)
        return {"rule": json_safe(found[0]), "event_id": ev["id"]}

    try:
        return {**live(), "source": "databricks"}
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Rule update using mock fallback: %s", type(exc).__name__)
        dataset = get_mock_dataset()
        row = next((item for item in dataset["rules"] if item.get("rule_id") == rule_id), None)
        if row is None:
            raise HTTPException(status_code=404, detail="Rule not found in mock data")
        row.update(fields)
        replace_mock_dataset(dataset)
        return {"rule": row, "source": "mock_fallback"}


@app.get("/api/audit-logs")
def get_audit_logs(
    actor_id: str | None = None,
    action: str | None = None,
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
) -> dict[str, Any]:
    dataset = load_dataset()
    all_rows = dataset.get("events", [])
    chain_result = verify_chain(all_rows)
    start, end = _utc(from_), _utc(to)
    items = []
    for row in all_rows:
        timestamp = _utc(row.get("ts"))
        if actor_id and actor_id.lower() not in str(row.get("actor_id", "")).lower():
            continue
        if action and action != row.get("action"):
            continue
        if start and (timestamp is None or timestamp < start):
            continue
        if end and (timestamp is None or timestamp > end):
            continue
        items.append(json_safe(row))
    return {"chain_valid": bool(chain_result["valid"]), "total": len(items), "items": items, "source": dataset.get("source", "mock_fallback")}


@app.post("/api/demo/reset")
def reset_demo() -> dict[str, Any]:
    def live() -> dict[str, Any]:
        with connect_databricks() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE governance_demo.audit.suspended_users SET unlocked_by = 'system_reset' WHERE unlocked_by IS NULL")
                cur.execute("UPDATE governance_demo.audit.violations SET status = CASE WHEN violation_id = 'V-1005' THEN 'pending_approval' ELSE 'open' END, action_taken = CASE WHEN violation_id = 'V-1005' THEN 'Cảnh báo khẩn, ticket GOV-205, chờ duyệt khóa TTL 4h' ELSE 'Reset demo' END")
        return {"reset": True}

    try:
        return {**live(), "source": "databricks"}
    except Exception as exc:
        logger.warning("Demo reset using mock fallback: %s", type(exc).__name__)
        reset_mock_dataset()
        return {"reset": True, "source": "mock_fallback"}
