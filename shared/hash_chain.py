"""Deterministic SHA-256 hash-chain functions shared by seed and API code."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

HASH_FIELDS = [
    "id", "ts", "actor_id", "action", "resource_id", "pii_fields",
    "row_count", "result", "prev_hash",
]
GENESIS_HASH = "GENESIS"


def normalize_ts(ts: datetime | str) -> str:
    """Return a timestamp as YYYY-MM-DDTHH:MM:SSZ (naive values are UTC)."""
    value = ts if isinstance(ts, datetime) else datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def event_payload(event: Mapping[str, Any]) -> dict[str, Any]:
    payload = {field: event.get(field) for field in HASH_FIELDS}
    payload["ts"] = normalize_ts(payload["ts"])
    return payload


def compute_hash(event: Mapping[str, Any], prev_hash: str | None = None) -> str:
    """Hash one event; an explicit prev_hash overrides the value on the event."""
    payload = event_payload(event)
    if prev_hash is not None:
        payload["prev_hash"] = prev_hash
    previous = str(payload["prev_hash"])
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{previous}|{canonical}".encode("utf-8")).hexdigest()


def verify_chain(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Verify events in chain order and report the first invalid row."""
    rows = list(events)
    if not rows:
        return {"valid": True, "checked_count": 0, "latest_hash": GENESIS_HASH}

    expected_prev = GENESIS_HASH
    for index, event in enumerate(rows):
        row_id = str(event.get("id", f"row-{index + 1}"))
        actual_hash = str(event.get("hash", ""))
        if str(event.get("prev_hash", "")) != expected_prev:
            return {
                "valid": False, "checked_count": index + 1, "broken_at_id": row_id,
                "expected_hash": expected_prev, "actual_hash": str(event.get("prev_hash", "")),
            }
        expected_hash = compute_hash(event)
        if actual_hash != expected_hash:
            return {
                "valid": False, "checked_count": index + 1, "broken_at_id": row_id,
                "expected_hash": expected_hash, "actual_hash": actual_hash,
            }
        expected_prev = actual_hash
    return {"valid": True, "checked_count": len(rows), "latest_hash": expected_prev}
