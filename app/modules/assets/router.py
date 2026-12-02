from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Path

from app.api.dependencies import TenantContext
from app.infrastructure.clients.probes import validate_host
from app.infrastructure.database import connection
from app.modules.assets.schemas import ValidationRequest
from app.services.audit import _audit, _enforce_action_limit
from app.services.policy import (
    _require_active_validation_scope,
    _scope_or_404,
)
from app.shared.authorization import iso_now
from app.shared.domains import is_excluded, is_within_domain

router = APIRouter(tags=["assets"])


@router.get("/v1/assets")
def list_assets(context: TenantContext) -> list[dict]:
    tenant_id, _ = context
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT a.id, a.scope_id, a.hostname, a.source, a.first_seen_at, a.last_seen_at
            FROM assets a
            WHERE a.tenant_id = ?
            ORDER BY a.hostname
            """,
            (tenant_id,),
        ).fetchall()
    return [dict(row) for row in rows]


@router.get("/v1/scopes/{scope_id}/coverage")
def scope_coverage(
    scope_id: Annotated[str, Path(min_length=36, max_length=36)],
    context: TenantContext,
) -> dict:
    tenant_id, _ = context
    with connection() as conn:
        scope = _scope_or_404(conn, tenant_id, scope_id)
        observations = conn.execute(
            """
            SELECT o.source, COUNT(*) AS observation_count,
                   COUNT(DISTINCT o.asset_id) AS asset_count,
                   MIN(o.observed_at) AS first_observed_at,
                   MAX(o.observed_at) AS last_observed_at
            FROM observations o
            JOIN assets a ON a.id = o.asset_id AND a.tenant_id = o.tenant_id
            WHERE o.tenant_id = ? AND a.scope_id = ?
              AND o.kind = 'passive_hostname_discovery'
            GROUP BY o.source
            """,
            (tenant_id, scope_id),
        ).fetchall()
        passive_events = conn.execute(
            """
            SELECT action, details_json, created_at
            FROM audit_log
            WHERE tenant_id = ? AND resource_id = ?
              AND action IN (
                  'passive_discovery', 'passive_discovery_sslmate',
                  'passive_discovery_commoncrawl',
                  'passive_discovery_completed', 'passive_discovery_failed'
              )
            ORDER BY created_at DESC
            LIMIT 100
            """,
            (tenant_id, scope_id),
        ).fetchall()
        active_observations = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM observations o
            JOIN assets a ON a.id = o.asset_id AND a.tenant_id = o.tenant_id
            WHERE o.tenant_id = ? AND a.scope_id = ?
              AND o.kind = 'safe_service_metadata'
            """,
            (tenant_id, scope_id),
        ).fetchone()["count"]
        active_event = conn.execute(
            """
            SELECT created_at
            FROM audit_log
            WHERE tenant_id = ? AND resource_id = ?
              AND action = 'active_validation_completed'
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (tenant_id, scope_id),
        ).fetchone()
        total_assets = conn.execute(
            "SELECT COUNT(*) AS count FROM assets WHERE tenant_id = ? AND scope_id = ?",
            (tenant_id, scope_id),
        ).fetchone()["count"]

    observation_by_source = {row["source"]: dict(row) for row in observations}
    sources = []
    for source, approved in (
        ("crt.sh", bool(scope["passive_lookup_approved"])),
        ("sslmate", bool(scope["sslmate_lookup_approved"])),
        ("commoncrawl", bool(scope["commoncrawl_lookup_approved"])),
    ):
        latest_event = None
        latest_details: dict = {}
        for event in passive_events:
            details = json.loads(event["details_json"])
            if details.get("source") == source:
                latest_event = event
                latest_details = details
                break
        if not approved:
            state = "not_approved"
        elif latest_event is None:
            state = "not_run"
        elif latest_event["action"] == "passive_discovery_failed":
            state = "failed"
        elif latest_event["action"] == "passive_discovery_completed":
            state = "partial" if latest_details.get("has_more") else "completed"
        else:
            state = "started_no_completion"
        source_observations = observation_by_source.get(source, {})
        sources.append(
            {
                "source": source,
                "approved": approved,
                "state": state,
                "last_event_at": latest_event["created_at"] if latest_event else None,
                "observation_count": source_observations.get("observation_count", 0),
                "assets_with_observations": source_observations.get("asset_count", 0),
                "first_observed_at": source_observations.get("first_observed_at"),
                "last_observed_at": source_observations.get("last_observed_at"),
                "last_run": (
                    {
                        key: latest_details.get(key)
                        for key in ("assets_seen", "assets_added", "pages_fetched", "has_more")
                    }
                    if latest_event
                    and latest_event["action"] == "passive_discovery_completed"
                    else None
                ),
            }
        )

    return {
        "scope_id": scope_id,
        "authorization": {
            "state": scope["state"],
            "expires_at": scope["expires_at"],
        },
        "total_assets": total_assets,
        "passive_sources": sources,
        "active_validation": {
            "enabled": bool(scope["active_checks_enabled"]),
            "window_start": scope["active_window_start"],
            "window_end": scope["active_window_end"],
            "observation_count": active_observations,
            "last_completed_at": active_event["created_at"] if active_event else None,
        },
        "completeness_note": (
            "Provider results are partial observations, not proof of complete asset coverage."
        ),
    }


@router.post("/v1/scopes/{scope_id}/validate")
def validate_scope_assets(
    scope_id: Annotated[str, Path(min_length=36, max_length=36)],
    payload: ValidationRequest,
    context: TenantContext,
) -> list[dict]:
    tenant_id, api_key_id = context
    with connection() as conn:
        scope = _scope_or_404(conn, tenant_id, scope_id)
        _require_active_validation_scope(scope)
        exclusions = json.loads(scope["excluded_domains_json"])
        conn.execute("BEGIN IMMEDIATE")
        _enforce_action_limit(
            conn,
            tenant_id,
            "active_validation",
            10,
            timedelta(minutes=1),
            global_max_actions=30,
        )
        assets = []
        for asset_id in payload.asset_ids:
            asset = conn.execute(
                """
                SELECT id, hostname FROM assets
                WHERE id = ? AND tenant_id = ? AND scope_id = ?
                """,
                (asset_id, tenant_id, scope_id),
            ).fetchone()
            if asset is None:
                raise HTTPException(
                    status_code=404,
                    detail="One or more assets were not found in this tenant scope.",
                )
            if not is_within_domain(asset["hostname"], scope["value"]):
                raise HTTPException(status_code=403, detail="Asset is outside verified scope.")
            if is_excluded(asset["hostname"], exclusions):
                raise HTTPException(status_code=403, detail="Asset is excluded by the rules of engagement.")
            assets.append(dict(asset))
        _audit(
            conn,
            tenant_id,
            api_key_id,
            "active_validation",
            scope_id,
            {"status": "started", "asset_count": len(assets), "ports": [443, 80]},
        )

    results = []
    for asset in assets:
        with connection() as conn:
            current_scope = _scope_or_404(conn, tenant_id, scope_id)
            _require_active_validation_scope(current_scope)
        result = validate_host(asset["hostname"], scope["value"])
        result["asset_id"] = asset["id"]
        results.append(result)

    now = iso_now()
    with connection() as conn:
        current_scope = _scope_or_404(conn, tenant_id, scope_id)
        _require_active_validation_scope(current_scope)
        for result in results:
            conn.execute(
                """
                INSERT INTO observations
                    (id, tenant_id, asset_id, kind, value_json, source, observed_at)
                VALUES (?, ?, ?, 'safe_service_metadata', ?, 'galeon_safe_probe', ?)
                """,
                (
                    str(uuid4()),
                    tenant_id,
                    result["asset_id"],
                    json.dumps(result, sort_keys=True),
                    now,
                ),
            )
            for service in result.get("services", []):
                tls = service.get("tls")
                if not tls or not tls.get("hostname_matches"):
                    continue
                expires_at = datetime.fromisoformat(tls["expires_at"])
                if expires_at <= datetime.now(timezone.utc) + timedelta(days=30):
                    fingerprint = hashlib.sha256(
                        (
                            f"{tenant_id}:{result['asset_id']}:tls_expiring:"
                            f"{tls['sha256_fingerprint']}"
                        ).encode()
                    ).hexdigest()
                    evidence = {
                        "certificate_expires_at": tls["expires_at"],
                        "certificate_sha256": tls["sha256_fingerprint"],
                        "observed_at": now,
                    }
                    conn.execute(
                        """
                        INSERT INTO findings (
                            id, tenant_id, asset_id, fingerprint, kind, title,
                            confidence, evidence_json, status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, 'tls_certificate_expiring',
                            'TLS certificate expires within 30 days or is expired',
                            'high', ?, 'open', ?, ?)
                        ON CONFLICT(tenant_id, fingerprint) DO UPDATE SET
                            evidence_json = excluded.evidence_json,
                            updated_at = excluded.updated_at
                        """,
                        (
                            str(uuid4()),
                            tenant_id,
                            result["asset_id"],
                            fingerprint,
                            json.dumps(evidence, sort_keys=True),
                            now,
                            now,
                        ),
                    )
        _audit(
            conn,
            tenant_id,
            api_key_id,
            "active_validation_completed",
            scope_id,
            {"asset_count": len(results), "method": "HEAD"},
        )
    return results

