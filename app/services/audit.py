from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import HTTPException


def _audit(
    conn: sqlite3.Connection,
    tenant_id: str,
    api_key_id: str,
    action: str,
    resource_id: str | None,
    details: dict | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_log
            (id, tenant_id, api_key_id, action, resource_id, details_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(uuid4()),
            tenant_id,
            api_key_id,
            action,
            resource_id,
            json.dumps(details or {}, sort_keys=True),
            datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        ),
    )


def _enforce_action_limit(
    conn: sqlite3.Connection,
    tenant_id: str,
    action: str,
    max_actions: int,
    window: timedelta,
    global_max_actions: int,
) -> None:
    cutoff = (datetime.now(timezone.utc) - window).isoformat(timespec="seconds")
    tenant_count = conn.execute(
        """
        SELECT COUNT(*) AS count FROM audit_log
        WHERE tenant_id = ? AND action = ? AND created_at >= ?
        """,
        (tenant_id, action, cutoff),
    ).fetchone()["count"]
    global_count = conn.execute(
        """
        SELECT COUNT(*) AS count FROM audit_log
        WHERE action = ? AND created_at >= ?
        """,
        (action, cutoff),
    ).fetchone()["count"]
    if tenant_count >= max_actions or global_count >= global_max_actions:
        raise HTTPException(
            status_code=429,
            detail="Service or tenant action limit reached; retry after the current window.",
        )
