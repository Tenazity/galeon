from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path

from app.api.dependencies import TenantContext
from app.infrastructure.database import connection
from app.modules.findings.schemas import DispositionUpdate
from app.services.audit import _audit
from app.shared.authorization import iso_now

router = APIRouter(tags=["findings"])


@router.get("/v1/findings")
def list_findings(context: TenantContext) -> list[dict]:
    tenant_id, api_key_id = context
    now = datetime.now(timezone.utc)
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT f.id, f.asset_id, a.hostname, f.kind, f.title, f.confidence,
                   f.evidence_json, f.status, f.disposition, f.disposition_expires_at,
                   f.created_at, f.updated_at
            FROM findings f
            JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
            WHERE f.tenant_id = ?
            ORDER BY f.updated_at DESC
            """,
            (tenant_id,),
        ).fetchall()
    findings = []
    for row in rows:
        finding = dict(row)
        expiry = finding["disposition_expires_at"]
        if (
            finding["status"] in ("accepted", "false_positive")
            and expiry
            and datetime.fromisoformat(expiry) <= now
        ):
            updated_at = iso_now()
            with connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    """
                    UPDATE findings
                    SET status = 'open', disposition = NULL,
                        disposition_expires_at = NULL, updated_at = ?
                    WHERE id = ? AND tenant_id = ? AND status IN ('accepted', 'false_positive')
                      AND disposition_expires_at = ?
                    """,
                    (updated_at, finding["id"], tenant_id, expiry),
                )
                if cursor.rowcount:
                    _audit(
                        conn,
                        tenant_id,
                        api_key_id,
                        "finding_disposition_expired",
                        finding["id"],
                    )
                    finding["status"] = "open"
                    finding["disposition"] = None
                    finding["disposition_expires_at"] = None
                    finding["updated_at"] = updated_at
                else:
                    latest = conn.execute(
                        """
                        SELECT status, disposition, disposition_expires_at, updated_at
                        FROM findings WHERE id = ? AND tenant_id = ?
                        """,
                        (finding["id"], tenant_id),
                    ).fetchone()
                    finding.update(dict(latest))
        finding["evidence"] = json.loads(finding.pop("evidence_json"))
        findings.append(finding)
    return findings


@router.patch("/v1/findings/{finding_id}")
def update_finding(
    finding_id: Annotated[str, Path(min_length=36, max_length=36)],
    payload: DispositionUpdate,
    context: TenantContext,
) -> dict[str, str]:
    tenant_id, api_key_id = context
    now = iso_now()
    with connection() as conn:
        row = conn.execute(
            "SELECT id FROM findings WHERE id = ? AND tenant_id = ?",
            (finding_id, tenant_id),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        conn.execute(
            """
            UPDATE findings
            SET status = ?, disposition = ?, disposition_expires_at = ?, updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (
                payload.status,
                payload.rationale,
                payload.expires_at.astimezone(timezone.utc).isoformat()
                if payload.expires_at
                else None,
                now,
                finding_id,
                tenant_id,
            ),
        )
        _audit(
            conn,
            tenant_id,
            api_key_id,
            "finding_disposition_updated",
            finding_id,
            {"status": payload.status},
        )
    return {
        "id": finding_id,
        "status": payload.status,
        "updated_at": now,
        "expires_at": (
            payload.expires_at.astimezone(timezone.utc).isoformat()
            if payload.expires_at
            else ""
        ),
    }

