from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import uuid4

import dns.exception
from fastapi import APIRouter, HTTPException, Path

from app.api.dependencies import TenantContext
from app.infrastructure.database import connection
from app.modules.scopes.schemas import ScopeCreate, ScopeView
from app.services.audit import _audit
from app.services.policy import _scope_or_404
from app.shared.authorization import iso_now, new_challenge, verify_dns_challenge
from app.shared.domains import is_within_domain, normalize_domain

router = APIRouter(tags=["scopes"])


@router.post("/v1/scopes", response_model=ScopeView, status_code=201)
def create_scope(payload: ScopeCreate, context: TenantContext) -> ScopeView:
    tenant_id, api_key_id = context
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Explicit customer authorization confirmation is required.",
        )
    try:
        domain = normalize_domain(payload.domain)
        exclusions = [normalize_domain(value) for value in payload.excluded_domains]
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if len(set(exclusions)) != len(exclusions):
        raise HTTPException(status_code=422, detail="Excluded domains must be unique.")
    if any(
        excluded == domain or not is_within_domain(excluded, domain)
        for excluded in exclusions
    ):
        raise HTTPException(
            status_code=422,
            detail="Excluded domains must be distinct subdomains within the authorized root.",
        )

    now = datetime.now(timezone.utc)
    scope_id = str(uuid4())
    challenge = new_challenge()
    expires_at = (now + timedelta(days=payload.expires_in_days)).isoformat(
        timespec="seconds"
    )
    try:
        with connection() as conn:
            conn.execute(
                """
                UPDATE scopes SET state = 'expired'
                WHERE tenant_id = ? AND state IN ('pending', 'verified')
                  AND expires_at <= ?
                """,
                (tenant_id, now.isoformat(timespec="seconds")),
            )
            existing = conn.execute(
                """
                SELECT id FROM scopes
                WHERE tenant_id = ? AND kind = 'domain' AND value = ?
                  AND state IN ('pending', 'verified')
                """,
                (tenant_id, domain),
            ).fetchone()
            if existing is not None:
                raise HTTPException(
                    status_code=409,
                    detail="This domain already has a pending or active scope for the tenant.",
                )
            conn.execute(
                """
                INSERT INTO scopes (
                    id, tenant_id, kind, value, challenge, state,
                    authorization_reference, authorized_at, expires_at,
                    passive_lookup_approved, sslmate_lookup_approved,
                    commoncrawl_lookup_approved,
                    active_checks_enabled,
                    active_window_start, active_window_end, excluded_domains_json, created_at
                ) VALUES (?, ?, 'domain', ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scope_id,
                    tenant_id,
                    domain,
                    challenge,
                    payload.authorization_reference,
                    now.isoformat(timespec="seconds"),
                    expires_at,
                    int(payload.passive_lookup_approved),
                    int(payload.sslmate_lookup_approved),
                    int(payload.commoncrawl_lookup_approved),
                    int(payload.active_checks_enabled),
                    payload.active_window_start.astimezone(timezone.utc).isoformat()
                    if payload.active_window_start
                    else None,
                    payload.active_window_end.astimezone(timezone.utc).isoformat()
                    if payload.active_window_end
                    else None,
                    json.dumps(exclusions),
                    now.isoformat(timespec="seconds"),
                ),
            )
            _audit(
                conn,
                tenant_id,
                api_key_id,
                "scope_created",
                scope_id,
                {"domain": domain, "authorization_reference": payload.authorization_reference},
            )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409, detail="This domain scope already exists for the tenant."
        ) from exc
    return ScopeView(
        id=scope_id,
        domain=domain,
        state="pending",
        dns_challenge_name=f"_galeon-verification.{domain}",
        dns_challenge_value=challenge,
        authorization_reference=payload.authorization_reference,
        expires_at=expires_at,
        passive_lookup_approved=payload.passive_lookup_approved,
        sslmate_lookup_approved=payload.sslmate_lookup_approved,
        commoncrawl_lookup_approved=payload.commoncrawl_lookup_approved,
        active_checks_enabled=payload.active_checks_enabled,
        active_window_start=(
            payload.active_window_start.astimezone(timezone.utc).isoformat()
            if payload.active_window_start
            else None
        ),
        active_window_end=(
            payload.active_window_end.astimezone(timezone.utc).isoformat()
            if payload.active_window_end
            else None
        ),
        excluded_domains=exclusions,
        verified_at=None,
    )


@router.get("/v1/scopes", response_model=list[ScopeView])
def list_scopes(context: TenantContext) -> list[ScopeView]:
    tenant_id, api_key_id = context
    now = iso_now()
    with connection() as conn:
        expired = conn.execute(
            """
            SELECT id FROM scopes
            WHERE tenant_id = ? AND state IN ('pending', 'verified') AND expires_at <= ?
            """,
            (tenant_id, now),
        ).fetchall()
        conn.execute(
            """
            UPDATE scopes SET state = 'expired'
            WHERE tenant_id = ? AND state IN ('pending', 'verified') AND expires_at <= ?
            """,
            (tenant_id, now),
        )
        for row in expired:
            _audit(conn, tenant_id, api_key_id, "scope_expired", row["id"])
        rows = conn.execute(
            "SELECT * FROM scopes WHERE tenant_id = ? ORDER BY created_at",
            (tenant_id,),
        ).fetchall()
    return [
        ScopeView(
            id=row["id"],
            domain=row["value"],
            state=row["state"],
            dns_challenge_name=f"_galeon-verification.{row['value']}",
            dns_challenge_value=row["challenge"],
            authorization_reference=row["authorization_reference"],
            expires_at=row["expires_at"],
            passive_lookup_approved=bool(row["passive_lookup_approved"]),
            sslmate_lookup_approved=bool(row["sslmate_lookup_approved"]),
            commoncrawl_lookup_approved=bool(row["commoncrawl_lookup_approved"]),
            active_checks_enabled=bool(row["active_checks_enabled"]),
            active_window_start=row["active_window_start"],
            active_window_end=row["active_window_end"],
            excluded_domains=json.loads(row["excluded_domains_json"]),
            verified_at=row["verified_at"],
        )
        for row in rows
    ]


@router.post("/v1/scopes/{scope_id}/revoke")
def revoke_scope(
    scope_id: Annotated[str, Path(min_length=36, max_length=36)],
    context: TenantContext,
) -> dict[str, str]:
    tenant_id, api_key_id = context
    with connection() as conn:
        scope = _scope_or_404(conn, tenant_id, scope_id)
        if scope["state"] in ("expired", "revoked"):
            raise HTTPException(status_code=409, detail="Scope is already inactive.")
        conn.execute(
            """
            UPDATE scopes
            SET state = 'revoked', active_checks_enabled = 0
            WHERE id = ? AND tenant_id = ?
            """,
            (scope_id, tenant_id),
        )
        _audit(conn, tenant_id, api_key_id, "scope_revoked", scope_id)
    return {"scope_id": scope_id, "state": "revoked"}


@router.post("/v1/scopes/{scope_id}/verify")
def verify_scope(
    scope_id: Annotated[str, Path(min_length=36, max_length=36)],
    context: TenantContext,
) -> dict[str, str]:
    tenant_id, api_key_id = context
    expired = False
    with connection() as conn:
        scope = _scope_or_404(conn, tenant_id, scope_id)
        if scope["state"] == "expired":
            raise HTTPException(status_code=409, detail="Scope authorization has expired.")
        if datetime.fromisoformat(scope["expires_at"]) <= datetime.now(timezone.utc):
            conn.execute("UPDATE scopes SET state = 'expired' WHERE id = ?", (scope_id,))
            expired = True
        else:
            try:
                verified = verify_dns_challenge(scope["value"], scope["challenge"])
            except dns.exception.DNSException as exc:
                raise HTTPException(
                    status_code=502, detail="DNS challenge lookup failed."
                ) from exc
            if not verified:
                raise HTTPException(
                    status_code=409,
                    detail="DNS challenge was not found; publish the exact TXT value and retry.",
                )
            verified_at = iso_now()
            conn.execute(
                "UPDATE scopes SET state = 'verified', verified_at = ? WHERE id = ? AND tenant_id = ?",
                (verified_at, scope_id, tenant_id),
            )
            _audit(conn, tenant_id, api_key_id, "scope_verified", scope_id)
    if expired:
        raise HTTPException(status_code=409, detail="Scope authorization has expired.")
    return {"scope_id": scope_id, "state": "verified", "verified_at": verified_at}

