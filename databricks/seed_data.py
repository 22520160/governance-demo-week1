"""Generate synthetic 30-day audit data and optionally insert it into Unity Catalog."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv

from shared.hash_chain import GENESIS_HASH, compute_hash, normalize_ts

EXPORT_PATH = PROJECT_ROOT / "databricks" / "seed_export.json"


def make_seed_data(now: datetime | None = None) -> dict[str, list[dict[str, Any]]]:
    """Build 50 synthetic profiles and 80 chronologically chained audit events."""
    end = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    profiles = [
        {"id": idx, "full_name": f"Synthetic Customer {idx:02d}", "phone": f"090000{idx:04d}", "cccd": f"000000000{idx:03d}"}
        for idx in range(1, 51)
    ]
    identities = [
        {"vid": "vid-3101", "email": "ds01@company.com", "actor_id": "ds01", "role": "ds"},
        {"vid": "vid-3102", "email": "mle02@company.com", "actor_id": "mle02", "role": "mle"},
    ]
    rules = [
        {"rule_id": "R-PII-OFFHOURS", "name": "PII ngoài giờ", "enabled": True, "mode": "active", "severity": "medium", "condition_json": {"hour_lt": 7, "hour_gte": 20, "weekends": True}, "actions": ["alert:#gov-alerts"]},
        {"rule_id": "R-PII-THRESHOLD", "name": "PII vượt ngưỡng", "enabled": True, "mode": "active", "severity": "medium", "condition_json": {"rows_per_hour_gt": 500}, "actions": ["alert:#gov-alerts", "ticket.create"]},
        {"rule_id": "R-PII-CRITICAL", "name": "PII nghiêm trọng", "enabled": True, "mode": "active", "severity": "high", "condition_json": {"rows_per_hour_gt": 1000, "large_offhours_access": True}, "actions": ["alert.urgent", "ticket.create", "approval.request:iam.suspend_sensitive:4h"]},
        {"rule_id": "R-AI-EXPORT-OFFHOURS", "name": "Xuất lớn ngoài giờ (AI gợi ý)", "enabled": True, "mode": "shadow", "severity": "medium", "condition_json": {"bytes_over_baseline": 5, "offhours": True}, "actions": ["shadow.alert", "review.request"]},
    ]

    # Every day contributes two PII accesses; ten days add a feature update and an export: 80 rows.
    events: list[dict[str, Any]] = []
    previous = GENESIS_HASH
    event_no = 1
    for day_offset in range(29, -1, -1):
        day = (end - timedelta(days=day_offset)).replace(hour=2, minute=0, second=0)
        daily: list[tuple[str, str, str, list[str], int, str]] = [
            ("ds01", "pii.view", "tbl_khach_hang", ["full_name", "phone"], 120, "success"),
            ("ds01", "pii.view", "tbl_khach_hang", ["full_name", "phone", "cccd"], 620, "success"),
        ]
        if day_offset % 3 == 0:
            daily.append(("mle02", "feature.update", "feat_churn_v2", [], 0, "success"))
        if day_offset % 3 == 1:
            daily.append(("ds01", "data.export", "synthetic_report.csv", [], 0, "success"))

        for offset, (actor, action, resource, pii_fields, row_count, result) in enumerate(daily):
            vid = "vid-3101" if actor == "ds01" else "vid-3102"
            email = "ds01@company.com" if actor == "ds01" else "mle02@company.com"
            event: dict[str, Any] = {
                "id": f"evt-{event_no:04d}",
                "ts": normalize_ts(day + timedelta(minutes=offset * 15)),
                "actor_id": actor,
                "action": action,
                "resource_id": resource,
                "pii_fields": pii_fields,
                "row_count": row_count,
                "result": result,
                "prev_hash": previous,
                "hash": "",
                "actor_roles": "ds" if actor == "ds01" else "mle",
                "context": json.dumps({"vid": vid, "email": email}, ensure_ascii=False),
            }
            event["hash"] = compute_hash(event, previous)
            events.append(event)
            previous = event["hash"]
            event_no += 1
    return {"cust_profile": profiles, "identity_map": identities, "rule_config": rules, "audit_bronze": events}


def export_json(data: dict[str, list[dict[str, Any]]]) -> Path:
    EXPORT_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return EXPORT_PATH


def connect_databricks():
    """Load .env and open the configured Databricks SQL Warehouse connection."""
    load_dotenv(PROJECT_ROOT / ".env")
    required = ("DATABRICKS_HOST", "DATABRICKS_WAREHOUSE_ID", "DATABRICKS_TOKEN")
    missing = [key for key in required if not os.getenv(key)]
    if missing:
        raise RuntimeError(f"Missing settings in .env: {', '.join(missing)}")
    from databricks import sql

    host = os.environ["DATABRICKS_HOST"].removeprefix("https://").rstrip("/")
    warehouse_id = os.environ["DATABRICKS_WAREHOUSE_ID"]
    print(f"Connecting to Databricks SQL Warehouse {warehouse_id} at {host}…")
    return sql.connect(
        server_hostname=host,
        http_path=f"/sql/1.0/warehouses/{warehouse_id}",
        access_token=os.environ["DATABRICKS_TOKEN"],
    )


def seed_databricks(data: dict[str, list[dict[str, Any]]]) -> None:
    """Insert the demo seed once; refuses to duplicate an existing audit chain."""
    connection = connect_databricks()
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM governance_demo.audit.audit_bronze")
            existing_count = int(cursor.fetchone()[0])
            if existing_count:
                raise RuntimeError(f"audit_bronze already has {existing_count} rows; refusing to append a second GENESIS chain")

            cursor.executemany(
                "INSERT INTO governance_demo.audit.cust_profile (id, full_name, phone, cccd) VALUES (?, ?, ?, ?)",
                [(row["id"], row["full_name"], row["phone"], row["cccd"]) for row in data["cust_profile"]],
            )
            print(f"Inserted {len(data['cust_profile'])} synthetic cust_profile rows.")
            cursor.executemany(
                "INSERT INTO governance_demo.audit.identity_map (vid, email, actor_id, role) VALUES (?, ?, ?, ?)",
                [(row["vid"], row["email"], row["actor_id"], row["role"]) for row in data["identity_map"]],
            )
            print(f"Inserted {len(data['identity_map'])} identity mappings.")
            cursor.executemany(
                "INSERT INTO governance_demo.audit.rule_config (rule_id, name, enabled, mode, severity, condition_json, actions) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(row["rule_id"], row["name"], row["enabled"], row["mode"], row["severity"], json.dumps(row["condition_json"], ensure_ascii=False), json.dumps(row["actions"], ensure_ascii=False)) for row in data["rule_config"]],
            )
            print(f"Inserted {len(data['rule_config'])} demo rules.")
            cursor.executemany(
                "INSERT INTO governance_demo.audit.audit_bronze (id, ts, actor_id, actor_roles, action, resource_id, pii_fields, row_count, context, result, prev_hash, hash) "
                "VALUES (?, to_timestamp(?), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(row["id"], row["ts"], row["actor_id"], row["actor_roles"], row["action"], row["resource_id"], json.dumps(row["pii_fields"], ensure_ascii=False), row["row_count"], row["context"], row["result"], row["prev_hash"], row["hash"]) for row in data["audit_bronze"]],
            )
            print(f"Inserted {len(data['audit_bronze'])} chained audit events.")
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-json", action="store_true", help=f"export local mock data to {EXPORT_PATH.name}")
    args = parser.parse_args()
    payload = make_seed_data()
    print(f"Prepared {len(payload['audit_bronze'])} events and {len(payload['cust_profile'])} synthetic profiles.")
    if args.export_json:
        path = export_json(payload)
        print(f"Exported mock data to {path}")
        return
    try:
        seed_databricks(payload)
        print("Databricks seeding completed successfully.")
    except Exception as exc:
        print(f"Seeding failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
