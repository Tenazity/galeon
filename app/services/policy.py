from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone

from fastapi import HTTPException


def _scope_or_404(
    conn: sqlite3.Connection, tenant_id: str, scope_id: str
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM scopes WHERE id = ? AND tenant_id = ?",
        (scope_id, tenant_id),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Scope not found.")
    return row


def _require_verified_scope(scope: sqlite3.Row) -> None:
    if scope["state"] != "verified":
        raise HTTPException(status_code=409, detail="Scope has not been verified.")
    if datetime.fromisoformat(scope["expires_at"]) <= datetime.now(timezone.utc):
        raise HTTPException(status_code=409, detail="Scope authorization has expired.")


def _require_active_window(scope: sqlite3.Row) -> None:
    start = scope["active_window_start"]
    end = scope["active_window_end"]
    if not start or not end:
        raise HTTPException(status_code=403, detail="No approved active-check window is configured.")
    now = datetime.now(timezone.utc)
    if not (datetime.fromisoformat(start) <= now <= datetime.fromisoformat(end)):
        raise HTTPException(status_code=403, detail="Outside the approved active-check window.")


def _require_active_validation_scope(scope: sqlite3.Row) -> None:
    _require_verified_scope(scope)
    if os.environ.get("GALEON_ACTIVE_CHECKS_ENABLED", "false").lower() != "true":
        raise HTTPException(
            status_code=503,
            detail="Active validation is disabled by the service-wide safety switch.",
        )
    if not scope["active_checks_enabled"]:
        raise HTTPException(
            status_code=403,
            detail="Active validation is disabled for this customer scope.",
        )
    _require_active_window(scope)

