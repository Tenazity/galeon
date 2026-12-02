from __future__ import annotations

import json

from fastapi import APIRouter

from app.api.dependencies import TenantContext
from app.infrastructure.database import connection

router = APIRouter(tags=["audit"])


@router.get("/v1/audit")
def list_audit_events(context: TenantContext) -> list[dict]:
    tenant_id, _ = context
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT id, action, resource_id, details_json, created_at
            FROM audit_log
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT 500
            """,
            (tenant_id,),
        ).fetchall()
    events = []
    for row in rows:
        event = dict(row)
        event["details"] = json.loads(event.pop("details_json"))
        events.append(event)
    return events

