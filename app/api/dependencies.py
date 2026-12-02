from __future__ import annotations

import hashlib
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status

from app.infrastructure.database import connection


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _tenant_context(
    authorization: Annotated[str | None, Header()] = None,
) -> tuple[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A tenant API key is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 256:
        raise HTTPException(status_code=401, detail="Invalid API key.")
    digest = _token_digest(token)
    with connection() as conn:
        row = conn.execute(
            """
            SELECT id, tenant_id FROM api_keys
            WHERE token_hash = ? AND revoked_at IS NULL
            """,
            (digest,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid API key.")
    return row["tenant_id"], row["id"]


TenantContext = Annotated[tuple[str, str], Depends(_tenant_context)]
