"""Databricks access and process-local JSON fallback for the demo API."""

from __future__ import annotations

import copy
import importlib.util
import json
import logging
import os
from pathlib import Path
from typing import Any, Callable, TypeVar

ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)
T = TypeVar("T")
_mock_store: dict[str, Any] | None = None
_initial_mock_store: dict[str, Any] | None = None


def connect_databricks():
    """Open a SQL Warehouse connection or raise a concise configuration error."""
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
    except ImportError:
        pass
    host, warehouse, token = (os.getenv(key, "").strip() for key in (
        "DATABRICKS_HOST", "DATABRICKS_WAREHOUSE_ID", "DATABRICKS_TOKEN"
    ))
    if not all((host, warehouse, token)):
        raise RuntimeError("Databricks settings are incomplete; configure DATABRICKS_HOST, DATABRICKS_WAREHOUSE_ID, and DATABRICKS_TOKEN in .env")
    try:
        from databricks import sql
        return sql.connect(
            server_hostname=host.removeprefix("https://").rstrip("/"),
            http_path=f"/sql/1.0/warehouses/{warehouse}",
            access_token=token,
        )
    except Exception as exc:
        raise RuntimeError(f"Databricks connection failed ({type(exc).__name__})") from exc


def row_dicts(cursor) -> list[dict[str, Any]]:
    columns = [column[0] for column in (cursor.description or [])]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def json_safe(value: Any) -> Any:
    if hasattr(value, "isoformat"):
        return value.isoformat().replace("+00:00", "Z")
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, list):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return {key: json_safe(item) for key, item in value.items()}
    return value


def _decode_event(row: dict[str, Any]) -> dict[str, Any]:
    fields = row.get("pii_fields")
    if isinstance(fields, str):
        try:
            row["pii_fields"] = json.loads(fields)
        except json.JSONDecodeError:
            pass
    return row


def get_mock_dataset() -> dict[str, Any]:
    """Return a defensive copy of seed_export.json, generating it in memory if absent."""
    global _mock_store, _initial_mock_store
    if _mock_store is None:
        filename = Path(os.getenv("GOVERNANCE_MOCK_JSON", "databricks/seed_export.json"))
        if not filename.is_absolute():
            filename = ROOT / filename
        if filename.exists():
            raw = json.loads(filename.read_text(encoding="utf-8"))
        else:
            spec = importlib.util.spec_from_file_location("governance_seed_data", ROOT / "databricks" / "seed_data.py")
            if spec is None or spec.loader is None:
                raise RuntimeError("Unable to load local seed data")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            raw = module.make_seed_data()
        _mock_store = {
            "events": raw.get("audit_bronze", raw.get("events", [])),
            "violations": raw.get("violations", []),
            "rules": raw.get("rule_config", raw.get("rules", [])),
            "suspended_users": raw.get("suspended_users", []),
        }
        _initial_mock_store = copy.deepcopy(_mock_store)
    return copy.deepcopy(_mock_store)


def replace_mock_dataset(dataset: dict[str, Any]) -> None:
    global _mock_store
    _mock_store = copy.deepcopy(dataset)


def reset_mock_dataset() -> dict[str, Any]:
    global _mock_store
    get_mock_dataset()
    _mock_store = copy.deepcopy(_initial_mock_store or {})
    return copy.deepcopy(_mock_store)


def fetch_live_dataset() -> dict[str, Any]:
    with connect_databricks() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, ts, actor_id, actor_roles, action, resource_id, pii_fields, row_count, context, result, prev_hash, hash FROM governance_demo.audit.audit_silver ORDER BY ts ASC, id ASC")
            events = [_decode_event(row) for row in row_dicts(cur)]
            cur.execute("SELECT v.violation_id, v.ts, v.rule_id, v.rule_name, v.severity, v.actor_id, v.event_ids, v.action_taken, v.status, v.ai_explanation, i.vid, i.email FROM governance_demo.audit.violations v LEFT JOIN governance_demo.audit.identity_map i ON v.actor_id = i.actor_id ORDER BY v.ts DESC")
            violations = row_dicts(cur)
            cur.execute("SELECT actor_id, reason, locked_at, expires_at, unlocked_by FROM governance_demo.audit.suspended_users")
            suspended_users = row_dicts(cur)
            cur.execute("SELECT rule_id, name, enabled, mode, severity, condition_json, actions FROM governance_demo.audit.rule_config ORDER BY rule_id")
            rules = row_dicts(cur)
    return {"events": events, "violations": violations, "suspended_users": suspended_users, "rules": rules, "source": "databricks"}


def load_dataset() -> dict[str, Any]:
    """Prefer Databricks, with a non-crashing mock fallback on any read failure."""
    try:
        return fetch_live_dataset()
    except Exception as exc:
        logger.warning("Using mock fallback: %s", type(exc).__name__)
        dataset = get_mock_dataset()
        dataset["source"] = "mock_fallback"
        return dataset


def with_live_or_mock(live: Callable[[], T], mock: Callable[[], T]) -> tuple[T, str]:
    try:
        return live(), "databricks"
    except Exception as exc:
        logger.warning("Databricks operation fell back to mock: %s", type(exc).__name__)
        return mock(), "mock_fallback"
