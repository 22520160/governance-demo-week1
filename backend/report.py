"""Weekly audit summary downloadable as Excel-friendly CSV or XLSX."""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from backend.data_source import load_dataset
from shared.hash_chain import normalize_ts, verify_chain

router = APIRouter(tags=["reports"])


def build_weekly_rows(dataset: dict[str, Any]) -> list[dict[str, Any]]:
    events = sorted(dataset.get("events", []), key=lambda row: normalize_ts(row["ts"]))
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    recent = [row for row in events if datetime.fromisoformat(normalize_ts(row["ts"]).replace("Z", "+00:00")) >= cutoff]
    checked = verify_chain(events)
    sensitive = [row for row in recent if row.get("action") in {"pii.view", "data.export"}]
    top_users = Counter(row.get("actor_id", "unknown") for row in recent if row.get("action") == "pii.view")
    violations = dataset.get("violations", [])
    by_rule = Counter(row.get("rule_id", "unknown") for row in violations)

    durations: list[float] = []
    for violation in violations:
        start = violation.get("ts")
        end = violation.get("resolved_ts") or violation.get("closed_ts")
        if start and end:
            start_dt = datetime.fromisoformat(normalize_ts(start).replace("Z", "+00:00"))
            end_dt = datetime.fromisoformat(normalize_ts(end).replace("Z", "+00:00"))
            durations.append(max(0.0, (end_dt - start_dt).total_seconds() / 60))
    mttr: str = f"{sum(durations) / len(durations):.1f} min" if durations else "N/A (no resolved violations)"
    top_text = "; ".join(f"{actor}: {count}" for actor, count in top_users.most_common(5)) or "None"
    rules_text = "; ".join(f"{rule}: {count}" for rule, count in sorted(by_rule.items())) or "None"
    first_hash = events[0].get("hash", "") if events else "GENESIS"
    latest_hash = events[-1].get("hash", "") if events else "GENESIS"
    return [{
        "period": f"Last 7 days ending {datetime.now(timezone.utc).date().isoformat()}",
        "sensitive_actions": len(sensitive),
        "top_pii_users": top_text,
        "violations_by_rule": rules_text,
        "mttr": mttr,
        "verify_chain": "VALID" if checked["valid"] else f"BROKEN at {checked.get('broken_at_id')}",
        "first_hash": first_hash,
        "latest_hash": latest_hash,
        "hash_range": f"{first_hash} → {latest_hash}",
    }]


@router.get("/api/reports/weekly")
def weekly_report(format: str = Query(default="csv", pattern="^(csv|xlsx)$")) -> StreamingResponse:
    try:
        rows = build_weekly_rows(load_dataset())
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    frame = pd.DataFrame(rows)
    if format == "csv":
        output = io.StringIO(newline="")
        frame.to_csv(output, index=False, quoting=csv.QUOTE_MINIMAL)
        content = io.BytesIO(("\ufeff" + output.getvalue()).encode("utf-8"))
        return StreamingResponse(content, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="governance-weekly-report.csv"'})
    output_xlsx = io.BytesIO()
    with pd.ExcelWriter(output_xlsx, engine="openpyxl") as writer:
        frame.to_excel(writer, index=False, sheet_name="Weekly report")
        sheet = writer.sheets["Weekly report"]
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for cells in sheet.columns:
            width = min(60, max(12, max(len(str(cell.value or "")) for cell in cells) + 2))
            sheet.column_dimensions[cells[0].column_letter].width = width
    output_xlsx.seek(0)
    return StreamingResponse(output_xlsx, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": 'attachment; filename="governance-weekly-report.xlsx"'})
