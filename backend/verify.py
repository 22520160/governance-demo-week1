"""Audit-chain verification endpoint. Tampering is performed on a deep copy."""

from __future__ import annotations

from copy import deepcopy

from fastapi import APIRouter, HTTPException

from backend.data_source import load_dataset
from shared.hash_chain import verify_chain
from shared.schemas import VerifyRequest, VerifyResponse

router = APIRouter(tags=["audit"])


@router.post("/api/audit-logs/verify", response_model=VerifyResponse)
def verify_audit_logs(request: VerifyRequest | None = None) -> dict[str, object]:
    """Verify current data; optionally alter a row_count only in request memory."""
    try:
        events = deepcopy(load_dataset().get("events", []))
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    tamper_row_id = request.tamper_row_id if request else None
    if tamper_row_id is not None:
        target = next((event for event in events if event.get("id") == tamper_row_id), None)
        if target is None:
            return {
                "valid": False, "checked_count": 0, "broken_at_id": tamper_row_id,
                "expected_hash": "row id present in audit data", "actual_hash": "not found",
            }
        target["row_count"] = int(target.get("row_count") or 0) + 1
    return verify_chain(events)
