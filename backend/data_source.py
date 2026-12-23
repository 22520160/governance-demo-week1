"""Load the same audit shape from local JSON or a Databricks SQL Warehouse."""

from __future__ import annotations

import json
import os
import logging
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)


def _decode_event(row: dict[str, Any]) -> dict[str, Any]:
    """Restore JSON columns to their canonical Python types before hashing."""
    fields = row.get("pii_fields")
    if isinstance(fields, str):
        try:
            row["pii_fields"] = json.loads(fields)
        except json.JSONDecodeError:
            row["pii_fields"] = fields
    return row


def _mock_data() -> dict[str, Any]:
    filename = Path(os.getenv("GOVERNANCE_MOCK_JSON", "databricks/seed_export.json"))
    if not filename.is_absolute():
        filename = ROOT / filename
    if not filename.exists():
        # Convenient on first run: use deterministic in-process seed data.
        import importlib.util
        seed_path = ROOT / "databricks" / "seed_data.py"
        spec = importlib.util.spec_from_file_location("governance_seed_data", seed_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Cannot load local mock seed module: {seed_path}")
        seed_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(seed_module)
        seed_data = seed_module.make_seed_data()
        return {"events": seed_data["audit_bronze"], "violations": seed_data.get("violations", [])}
    seed_data = json.loads(filename.read_text(encoding="utf-8"))
    return {"events": seed_data.get("audit_bronze", seed_data.get("events", [])), "violations": seed_data.get("violations", [])}


def load_dataset() -> dict[str, Any]:
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
    except ImportError:
        pass
    host = os.getenv("DATABRICKS_HOST")
    token = os.getenv("DATABRICKS_TOKEN")
    warehouse = os.getenv("DATABRICKS_WAREHOUSE_ID")
    if not (host and token and warehouse):
        return _mock_data()

    from databricks import sql
    clean_host = host.removeprefix("https://").rstrip("/")
    try:
        with sql.connect(server_hostname=clean_host, http_path=f"/sql/1.0/warehouses/{warehouse}", access_token=token) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, ts, actor_id, actor_roles, action, resource_id, pii_fields, row_count, context, result, prev_hash, hash FROM governance_demo.audit.audit_silver ORDER BY ts ASC, id ASC")
                columns = [column[0] for column in cur.description]
                events = [_decode_event(dict(zip(columns, row))) for row in cur.fetchall()]
                cur.execute("SELECT violation_id, ts, rule_id, rule_name, severity, actor_id, event_ids, action_taken, status, ai_explanation FROM governance_demo.audit.violations")
                columns = [column[0] for column in cur.description]
                violations = [dict(zip(columns, row)) for row in cur.fetchall()]
    except Exception as exc:
        logger.exception("Databricks audit data query failed")
        raise RuntimeError(f"Databricks query failed ({type(exc).__name__}); check host, warehouse, token, and table access") from exc
    return {"events": events, "violations": violations}
