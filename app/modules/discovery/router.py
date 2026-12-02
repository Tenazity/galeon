from __future__ import annotations

import json
from datetime import timedelta
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Path, Query

from app.api.dependencies import TenantContext
from app.infrastructure.database import connection
from app.modules.discovery.service import (
    DiscoveryError,
    discover_from_certificate_transparency,
    discover_from_commoncrawl,
    discover_from_sslmate,
)
from app.services.audit import _audit, _enforce_action_limit
from app.services.policy import (
    _require_verified_scope,
    _scope_or_404,
)
from app.shared.authorization import iso_now
from app.shared.domains import is_excluded, is_within_domain

router = APIRouter(tags=["passive-discovery"])


@router.post("/v1/scopes/{scope_id}/discover")
def discover_scope(
    scope_id: Annotated[str, Path(min_length=36, max_length=36)],
    context: TenantContext,
    source: Literal["crt.sh", "sslmate", "commoncrawl"] = Query(default="crt.sh"),
) -> dict:
    tenant_id, api_key_id = context
    with connection() as conn:
        scope = _scope_or_404(conn, tenant_id, scope_id)
        _require_verified_scope(scope)
        approval_column = {
            "crt.sh": "passive_lookup_approved",
            "sslmate": "sslmate_lookup_approved",
            "commoncrawl": "commoncrawl_lookup_approved",
        }[source]
        approved = bool(scope[approval_column])
        if not approved:
            raise HTTPException(
                status_code=403,
                detail=f"Customer approval for the {source} certificate-transparency lookup is required.",
            )
        conn.execute("BEGIN IMMEDIATE")
        action = {
            "crt.sh": "passive_discovery",
            "sslmate": "passive_discovery_sslmate",
            "commoncrawl": "passive_discovery_commoncrawl",
        }[source]
        max_tenant_actions = {"crt.sh": 5, "sslmate": 1, "commoncrawl": 1}[source]
        action_window = (
            timedelta(days=1) if source == "commoncrawl" else timedelta(hours=1)
        )
        max_global_actions = {
            "crt.sh": 100,
            "sslmate": 2,
            "commoncrawl": 2,
        }[source]
        _enforce_action_limit(
            conn,
            tenant_id,
            action,
            max_tenant_actions,
            action_window,
            global_max_actions=max_global_actions,
        )
        _audit(
            conn,
            tenant_id,
            api_key_id,
            action,
            scope_id,
            {"source": source, "status": "started"},
        )
    try:
        if source == "crt.sh":
            batch = discover_from_certificate_transparency(scope["value"])
        elif source == "sslmate":
            batch = discover_from_sslmate(scope["value"])
        else:
            batch = discover_from_commoncrawl(scope["value"])
        evidence_by_hostname = batch.evidence_by_hostname
        hostnames = sorted(evidence_by_hostname)
        pages_fetched = batch.pages_fetched
        has_more = batch.has_more
    except DiscoveryError as exc:
        with connection() as conn:
            _audit(
                conn,
                tenant_id,
                api_key_id,
                "passive_discovery_failed",
                scope_id,
                {"source": source},
            )
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    now = iso_now()
    inserted = 0
    with connection() as conn:
        current_scope = _scope_or_404(conn, tenant_id, scope_id)
        _require_verified_scope(current_scope)
        exclusions = json.loads(current_scope["excluded_domains_json"])
        for hostname in hostnames:
            if not is_within_domain(hostname, current_scope["value"]) or is_excluded(
                hostname, exclusions
            ):
                continue
            asset = conn.execute(
                """
                SELECT id FROM assets
                WHERE tenant_id = ? AND scope_id = ? AND hostname = ?
                """,
                (tenant_id, scope_id, hostname),
            ).fetchone()
            if asset is None:
                asset_id = str(uuid4())
                asset_source = {
                    "crt.sh": "crt_sh_certificate_transparency",
                    "sslmate": "sslmate_certificate_transparency",
                    "commoncrawl": "commoncrawl_archive",
                }[source]
                conn.execute(
                    """
                    INSERT INTO assets
                        (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        asset_id,
                        tenant_id,
                        scope_id,
                        hostname,
                        asset_source,
                        now,
                        now,
                    ),
                )
                inserted += 1
            else:
                asset_id = asset["id"]
                conn.execute(
                    """
                    UPDATE assets SET last_seen_at = ?
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (now, asset_id, tenant_id),
                )
            for evidence in evidence_by_hostname.get(hostname, [])[:20]:
                conn.execute(
                    """
                    INSERT INTO observations
                        (id, tenant_id, asset_id, kind, value_json, source, observed_at)
                    VALUES (?, ?, ?, 'passive_hostname_discovery', ?, ?, ?)
                    """,
                    (
                        str(uuid4()),
                        tenant_id,
                        asset_id,
                        json.dumps(evidence, sort_keys=True),
                        source,
                        now,
                    ),
                )
        _audit(
            conn,
            tenant_id,
            api_key_id,
            "passive_discovery_completed",
            scope_id,
            {
                "source": source,
                "assets_seen": len(hostnames),
                "assets_added": inserted,
                "pages_fetched": pages_fetched,
                "has_more": has_more,
            },
        )
    return {
        "scope_id": scope_id,
        "source": source,
        "assets_seen": len(hostnames),
        "assets_added": inserted,
        "pages_fetched": pages_fetched,
        "has_more": has_more,
    }

