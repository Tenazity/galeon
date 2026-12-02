from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import api
from app.infrastructure.database import connection, initialize_database
from app.modules.assets import router as assets_router
from app.modules.discovery import router as discovery_router
from app.modules.discovery.service import DiscoveryError, PassiveDiscoveryBatch
from app.modules.scopes import router as scopes_router
from app.shared.domains import is_within_domain


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("GALEON_DB_PATH", str(tmp_path / "test.db"))
    initialize_database()
    with connection() as conn:
        for tenant_id, token in (("tenant-a", "galeon-test-a"), ("tenant-b", "galeon-test-b")):
            conn.execute(
                "INSERT INTO tenants (id, name, created_at) VALUES (?, ?, '2026-01-01T00:00:00+00:00')",
                (tenant_id, tenant_id),
            )
            conn.execute(
                """
                INSERT INTO api_keys (id, tenant_id, token_hash, label, created_at)
                VALUES (?, ?, ?, 'test', '2026-01-01T00:00:00+00:00')
                """,
                (f"key-{tenant_id}", tenant_id, hashlib.sha256(token.encode()).hexdigest()),
            )
    with TestClient(api.app) as test_client:
        yield test_client


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_scope_requires_authorization_and_dns_verification(client, monkeypatch):
    denied = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": False,
            "authorization_reference": "customer ticket",
        },
    )
    assert denied.status_code == 400

    now = datetime.now(timezone.utc)
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "Example.COM.",
            "authorization_confirmed": True,
            "authorization_reference": "customer ticket 123",
            "passive_lookup_approved": True,
            "active_checks_enabled": True,
            "active_window_start": (now - timedelta(minutes=5)).isoformat(),
            "active_window_end": (now + timedelta(hours=1)).isoformat(),
            "excluded_domains": ["admin.example.com"],
        },
    )
    assert created.status_code == 201
    scope = created.json()
    assert scope["domain"] == "example.com"
    assert scope["state"] == "pending"

    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    verified = client.post(
        f"/v1/scopes/{scope['id']}/verify", headers=auth("galeon-test-a")
    )
    assert verified.status_code == 200
    assert verified.json()["state"] == "verified"


def test_tenant_scope_and_assets_are_isolated(client):
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-123",
        },
    )
    scope_id = created.json()["id"]

    tenant_b_scopes = client.get("/v1/scopes", headers=auth("galeon-test-b"))
    assert tenant_b_scopes.status_code == 200
    assert tenant_b_scopes.json() == []
    tenant_a_audit = client.get("/v1/audit", headers=auth("galeon-test-a"))
    tenant_b_audit = client.get("/v1/audit", headers=auth("galeon-test-b"))
    assert any(event["action"] == "scope_created" for event in tenant_a_audit.json())
    assert tenant_b_audit.json() == []

    hidden_scope = client.post(
        f"/v1/scopes/{scope_id}/verify", headers=auth("galeon-test-b")
    )
    assert hidden_scope.status_code == 404


def test_revoking_a_scope_stops_future_checks_and_allows_reauthorization(client):
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-revoke-1",
        },
    ).json()
    duplicate = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-revoke-2",
        },
    )
    assert duplicate.status_code == 409

    revoked = client.post(
        f"/v1/scopes/{created['id']}/revoke", headers=auth("galeon-test-a")
    )
    assert revoked.status_code == 200
    assert revoked.json()["state"] == "revoked"
    assert client.post(
        f"/v1/scopes/{created['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 409

    replacement = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-revoke-2",
        },
    )
    assert replacement.status_code == 201


def test_expired_scope_is_shown_as_inactive_and_can_be_reauthorized(client):
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-expired-1",
        },
    ).json()
    with connection() as conn:
        conn.execute(
            "UPDATE scopes SET expires_at = '2020-01-01T00:00:00+00:00' WHERE id = ?",
            (created["id"],),
        )
    scopes = client.get("/v1/scopes", headers=auth("galeon-test-a")).json()
    assert scopes[0]["state"] == "expired"
    replacement = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-expired-2",
        },
    )
    assert replacement.status_code == 201


def test_discovery_only_persists_in_scope_hosts(client, monkeypatch):
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-456",
            "passive_lookup_approved": True,
            "excluded_domains": ["admin.example.com"],
        },
    ).json()
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{created['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200

    monkeypatch.setattr(
        discovery_router,
        "discover_from_certificate_transparency",
        lambda domain: PassiveDiscoveryBatch(
            evidence_by_hostname={
                "example.com": [{"provider": "crt.sh", "record_id": "ct-1"}],
                "www.example.com": [{"provider": "crt.sh", "record_id": "ct-2"}],
                "admin.example.com": [{"provider": "crt.sh", "record_id": "ct-3"}],
                "badexample.com": [{"provider": "crt.sh", "record_id": "ct-4"}],
                "other.test": [{"provider": "crt.sh", "record_id": "ct-5"}],
            },
            pages_fetched=1,
            has_more=False,
        ),
    )
    response = client.post(
        f"/v1/scopes/{created['id']}/discover", headers=auth("galeon-test-a")
    )
    assert response.status_code == 200
    assets = client.get("/v1/assets", headers=auth("galeon-test-a")).json()
    assert {asset["hostname"] for asset in assets} == {
        "example.com",
        "www.example.com",
    }
    with connection() as conn:
        observations = conn.execute(
            "SELECT source, value_json FROM observations"
        ).fetchall()
    assert observations
    assert all(row["source"] == "crt.sh" for row in observations)
    assert all(json.loads(row["value_json"])["provider"] == "crt.sh" for row in observations)
    assert {json.loads(row["value_json"])["record_id"] for row in observations} == {
        "ct-1",
        "ct-2",
    }


def test_sslmate_discovery_requires_source_specific_approval_and_persists_evidence(
    client, monkeypatch
):
    denied_scope = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "unapproved.example",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-sslmate-denied",
        },
    ).json()
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{denied_scope['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    called = False

    def should_not_discover(_domain):
        nonlocal called
        called = True
        raise AssertionError("unapproved provider must not be queried")

    monkeypatch.setattr(discovery_router, "discover_from_sslmate", should_not_discover)
    denied = client.post(
        f"/v1/scopes/{denied_scope['id']}/discover?source=sslmate",
        headers=auth("galeon-test-a"),
    )
    assert denied.status_code == 403
    assert called is False

    approved_scope = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "approved.example",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-sslmate-approved",
            "sslmate_lookup_approved": True,
        },
    ).json()
    assert approved_scope["sslmate_lookup_approved"] is True
    assert client.post(
        f"/v1/scopes/{approved_scope['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    monkeypatch.setattr(
        discovery_router,
        "discover_from_sslmate",
        lambda domain: PassiveDiscoveryBatch(
            evidence_by_hostname={
                "www.approved.example": [
                    {
                        "provider": "sslmate",
                        "issuance_id": "issuance-123",
                        "cert_sha256": "abc123",
                    }
                ],
                "outside.test": [{"provider": "sslmate", "issuance_id": "outside"}],
            },
            pages_fetched=2,
            has_more=True,
        ),
    )
    response = client.post(
        f"/v1/scopes/{approved_scope['id']}/discover?source=sslmate",
        headers=auth("galeon-test-a"),
    )

    assert response.status_code == 200
    assert response.json() == {
        "scope_id": approved_scope["id"],
        "source": "sslmate",
        "assets_seen": 2,
        "assets_added": 1,
        "pages_fetched": 2,
        "has_more": True,
    }
    assets = client.get("/v1/assets", headers=auth("galeon-test-a")).json()
    assert {asset["hostname"] for asset in assets} == {"www.approved.example"}
    assert assets[0]["source"] == "sslmate_certificate_transparency"
    with connection() as conn:
        observation = conn.execute(
            """
            SELECT tenant_id, source, value_json FROM observations
            WHERE kind = 'passive_hostname_discovery'
            """
        ).fetchone()
    assert observation["tenant_id"] == "tenant-a"
    assert observation["source"] == "sslmate"
    assert json.loads(observation["value_json"])["issuance_id"] == "issuance-123"

    coverage = client.get(
        f"/v1/scopes/{approved_scope['id']}/coverage",
        headers=auth("galeon-test-a"),
    )
    assert coverage.status_code == 200
    coverage_data = coverage.json()
    assert coverage_data["total_assets"] == 1
    sources = {item["source"]: item for item in coverage_data["passive_sources"]}
    assert sources["crt.sh"]["state"] == "not_approved"
    sslmate = sources["sslmate"]
    assert sslmate["approved"] is True
    assert sslmate["state"] == "partial"
    assert sslmate["observation_count"] == 1
    assert sslmate["assets_with_observations"] == 1
    assert sslmate["last_event_at"] is not None
    assert sslmate["first_observed_at"] == sslmate["last_observed_at"]
    assert sslmate["last_run"] == {
        "assets_seen": 2,
        "assets_added": 1,
        "pages_fetched": 2,
        "has_more": True,
    }
    assert coverage_data["active_validation"]["enabled"] is False
    assert "not proof of complete asset coverage" in coverage_data["completeness_note"]
    hidden_coverage = client.get(
        f"/v1/scopes/{approved_scope['id']}/coverage",
        headers=auth("galeon-test-b"),
    )
    assert hidden_coverage.status_code == 404


def test_sslmate_failures_appear_in_coverage_without_creating_assets(client, monkeypatch):
    scope = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "failure.example",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-sslmate-failure",
            "sslmate_lookup_approved": True,
        },
    ).json()
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{scope['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200

    def fail_lookup(_domain):
        raise DiscoveryError("provider unavailable")

    monkeypatch.setattr(discovery_router, "discover_from_sslmate", fail_lookup)
    response = client.post(
        f"/v1/scopes/{scope['id']}/discover?source=sslmate",
        headers=auth("galeon-test-a"),
    )
    assert response.status_code == 502

    coverage = client.get(
        f"/v1/scopes/{scope['id']}/coverage",
        headers=auth("galeon-test-a"),
    )
    assert coverage.status_code == 200
    sources = {item["source"]: item for item in coverage.json()["passive_sources"]}
    assert sources["sslmate"]["state"] == "failed"
    assert sources["sslmate"]["observation_count"] == 0
    assert coverage.json()["total_assets"] == 0


def test_commoncrawl_discovery_is_consent_gated_and_reported_as_historical(
    client, monkeypatch
):
    denied_scope = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "unapproved-archive.example",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-commoncrawl-denied",
        },
    ).json()
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{denied_scope['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    queried = False

    def should_not_query_commoncrawl(_domain):
        nonlocal queried
        queried = True
        raise AssertionError("unapproved archive source must not be queried")

    monkeypatch.setattr(discovery_router, "discover_from_commoncrawl", should_not_query_commoncrawl)
    denied = client.post(
        f"/v1/scopes/{denied_scope['id']}/discover?source=commoncrawl",
        headers=auth("galeon-test-a"),
    )
    assert denied.status_code == 403
    assert queried is False

    approved_scope = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "archive.example",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-commoncrawl-approved",
            "commoncrawl_lookup_approved": True,
        },
    ).json()
    assert approved_scope["commoncrawl_lookup_approved"] is True
    assert client.post(
        f"/v1/scopes/{approved_scope['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    monkeypatch.setattr(
        discovery_router,
        "discover_from_commoncrawl",
        lambda domain: PassiveDiscoveryBatch(
            evidence_by_hostname={
                "www.archive.example": [
                    {
                        "provider": "commoncrawl",
                        "collection_id": "CC-MAIN-2026-11",
                        "evidence_type": "historical_url_host",
                        "crawl_timestamp": "20240102030405",
                        "archived_status": "200",
                    }
                ],
                "outside.test": [{"provider": "commoncrawl"}],
            },
            pages_fetched=1,
            has_more=False,
        ),
    )
    response = client.post(
        f"/v1/scopes/{approved_scope['id']}/discover?source=commoncrawl",
        headers=auth("galeon-test-a"),
    )

    assert response.status_code == 200
    assert response.json()["source"] == "commoncrawl"
    assert response.json()["assets_added"] == 1
    assets = client.get("/v1/assets", headers=auth("galeon-test-a")).json()
    assert [asset["hostname"] for asset in assets] == ["www.archive.example"]
    assert assets[0]["source"] == "commoncrawl_archive"
    coverage = client.get(
        f"/v1/scopes/{approved_scope['id']}/coverage",
        headers=auth("galeon-test-a"),
    )
    sources = {item["source"]: item for item in coverage.json()["passive_sources"]}
    assert sources["commoncrawl"]["state"] == "completed"
    assert sources["commoncrawl"]["observation_count"] == 1
    assert client.get(
        f"/v1/scopes/{approved_scope['id']}/coverage",
        headers=auth("galeon-test-b"),
    ).status_code == 404


def test_commoncrawl_discovery_obeys_daily_tenant_limit(client, monkeypatch):
    scopes = []
    for domain in ("first-archive.example", "second-archive.example"):
        scope = client.post(
            "/v1/scopes",
            headers=auth("galeon-test-a"),
            json={
                "domain": domain,
                "authorization_confirmed": True,
                "authorization_reference": f"ticket-{domain}",
                "commoncrawl_lookup_approved": True,
            },
        ).json()
        scopes.append(scope)
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    for scope in scopes:
        assert client.post(
            f"/v1/scopes/{scope['id']}/verify", headers=auth("galeon-test-a")
        ).status_code == 200
    queries = []

    def empty_lookup(domain):
        queries.append(domain)
        return PassiveDiscoveryBatch({}, pages_fetched=1, has_more=False)

    monkeypatch.setattr(discovery_router, "discover_from_commoncrawl", empty_lookup)
    first = client.post(
        f"/v1/scopes/{scopes[0]['id']}/discover?source=commoncrawl",
        headers=auth("galeon-test-a"),
    )
    second = client.post(
        f"/v1/scopes/{scopes[1]['id']}/discover?source=commoncrawl",
        headers=auth("galeon-test-a"),
    )

    assert first.status_code == 200
    assert second.status_code == 429
    assert queries == ["first-archive.example"]


def test_validation_requires_enabled_verified_scope_and_owned_asset(client, monkeypatch):
    monkeypatch.setenv("GALEON_ACTIVE_CHECKS_ENABLED", "true")
    now = datetime.now(timezone.utc)
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-789",
            "active_checks_enabled": True,
            "active_window_start": (now - timedelta(minutes=5)).isoformat(),
            "active_window_end": (now + timedelta(hours=1)).isoformat(),
            "excluded_domains": ["admin.example.com"],
        },
    ).json()
    blocked = client.post(
        f"/v1/scopes/{created['id']}/validate",
        headers=auth("galeon-test-a"),
        json={"asset_ids": [str(uuid4())]},
    )
    assert blocked.status_code == 409

    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{created['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    with connection() as conn:
        conn.execute(
            """
            INSERT INTO assets
                (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
            VALUES ('asset-1', 'tenant-a', ?, 'www.example.com', 'test', 'now', 'now')
            """,
            (created["id"],),
        )
        conn.execute(
            """
            INSERT INTO assets
                (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
            VALUES ('asset-excluded', 'tenant-a', ?, 'admin.example.com', 'test', 'now', 'now')
            """,
            (created["id"],),
        )
    monkeypatch.setattr(
        assets_router,
        "validate_host",
        lambda hostname, root: {
            "hostname": hostname,
            "dns": {"status": "resolved", "addresses": ["203.0.113.1"]},
            "services": [],
        },
    )
    response = client.post(
        f"/v1/scopes/{created['id']}/validate",
        headers=auth("galeon-test-a"),
        json={"asset_ids": ["asset-1"]},
    )
    assert response.status_code == 200
    excluded = client.post(
        f"/v1/scopes/{created['id']}/validate",
        headers=auth("galeon-test-a"),
        json={"asset_ids": ["asset-excluded"]},
    )
    assert excluded.status_code == 403

    out_of_scope = client.post(
        f"/v1/scopes/{created['id']}/validate",
        headers=auth("galeon-test-a"),
        json={"asset_ids": [str(uuid4())]},
    )
    assert out_of_scope.status_code == 404


def test_findings_cannot_be_read_or_changed_across_tenants(client):
    finding_id = str(uuid4())
    asset_id = str(uuid4())
    with connection() as conn:
        scope_id = str(uuid4())
        conn.execute(
            """
            INSERT INTO scopes (
                id, tenant_id, kind, value, challenge, state,
                authorization_reference, authorized_at, expires_at, created_at, verified_at
            ) VALUES (?, 'tenant-a', 'domain', 'example.com', 'challenge', 'verified',
                      'ticket', '2026-01-01T00:00:00+00:00',
                      '2027-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00',
                      '2026-01-01T00:00:00+00:00')
            """,
            (scope_id,),
        )
        conn.execute(
            """
            INSERT INTO assets
                (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
            VALUES (?, 'tenant-a', ?, 'example.com', 'test', 'now', 'now')
            """,
            (asset_id, scope_id),
        )
        conn.execute(
            """
            INSERT INTO findings (
                id, tenant_id, asset_id, fingerprint, kind, title, confidence,
                evidence_json, status, created_at, updated_at
            ) VALUES (?, 'tenant-a', ?, 'fingerprint', 'test', 'Finding', 'high',
                      ?, 'open', 'now', 'now')
            """,
            (finding_id, asset_id, json.dumps({"proof": "metadata"})),
        )
    assert client.get("/v1/findings", headers=auth("galeon-test-b")).json() == []
    response = client.patch(
        f"/v1/findings/{finding_id}",
        headers=auth("galeon-test-b"),
        json={"status": "resolved", "rationale": "not authorized"},
    )
    assert response.status_code == 404


def test_false_positive_disposition_requires_and_expires(client):
    finding_id = str(uuid4())
    asset_id = str(uuid4())
    scope_id = str(uuid4())
    with connection() as conn:
        conn.execute(
            """
            INSERT INTO scopes (
                id, tenant_id, kind, value, challenge, state,
                authorization_reference, authorized_at, expires_at, created_at
            ) VALUES (?, 'tenant-a', 'domain', 'example.com', 'challenge', 'verified',
                      'ticket', '2026-01-01T00:00:00+00:00',
                      '2027-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')
            """,
            (scope_id,),
        )
        conn.execute(
            """
            INSERT INTO assets
                (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
            VALUES (?, 'tenant-a', ?, 'example.com', 'test', 'now', 'now')
            """,
            (asset_id, scope_id),
        )
        conn.execute(
            """
            INSERT INTO findings (
                id, tenant_id, asset_id, fingerprint, kind, title, confidence,
                evidence_json, status, created_at, updated_at
            ) VALUES (?, 'tenant-a', ?, 'fp-expiring', 'test', 'Finding', 'high',
                      '{}', 'open', 'now', 'now')
            """,
            (finding_id, asset_id),
        )
    missing_expiry = client.patch(
        f"/v1/findings/{finding_id}",
        headers=auth("galeon-test-a"),
        json={"status": "false_positive", "rationale": "reviewed"},
    )
    assert missing_expiry.status_code == 422

    expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    disposition = client.patch(
        f"/v1/findings/{finding_id}",
        headers=auth("galeon-test-a"),
        json={
            "status": "false_positive",
            "rationale": "Customer confirmed not applicable",
            "expires_at": expiry,
        },
    )
    assert disposition.status_code == 200
    with connection() as conn:
        conn.execute(
            """
            UPDATE findings SET disposition_expires_at = '2020-01-01T00:00:00+00:00'
            WHERE id = ?
            """,
            (finding_id,),
        )
    findings = client.get("/v1/findings", headers=auth("galeon-test-a")).json()
    assert findings[0]["status"] == "open"
    assert findings[0]["disposition"] is None


def test_domain_scope_matching_is_label_bounded():
    assert is_within_domain("api.example.com", "example.com")
    assert not is_within_domain("badexample.com", "example.com")


def test_database_rejects_cross_tenant_asset_relationships(client):
    with connection() as conn:
        conn.execute(
            """
            INSERT INTO scopes (
                id, tenant_id, kind, value, challenge, state,
                authorization_reference, authorized_at, expires_at, created_at
            ) VALUES ('tenant-a-scope', 'tenant-a', 'domain', 'example.com', 'challenge',
                      'pending', 'ticket', '2026-01-01T00:00:00+00:00',
                      '2027-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')
            """
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO assets
                    (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
                VALUES ('cross-tenant-asset', 'tenant-b', 'tenant-a-scope',
                        'example.com', 'test', 'now', 'now')
                """
            )


def test_active_scopes_require_an_explicit_time_window(client):
    response = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-roE",
            "active_checks_enabled": True,
        },
    )
    assert response.status_code == 422


def test_active_checks_have_a_service_wide_kill_switch(client, monkeypatch):
    now = datetime.now(timezone.utc)
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-kill-switch",
            "active_checks_enabled": True,
            "active_window_start": (now - timedelta(minutes=5)).isoformat(),
            "active_window_end": (now + timedelta(hours=1)).isoformat(),
        },
    ).json()
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{created['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    monkeypatch.setenv("GALEON_ACTIVE_CHECKS_ENABLED", "false")
    response = client.post(
        f"/v1/scopes/{created['id']}/validate",
        headers=auth("galeon-test-a"),
        json={"asset_ids": ["some-asset"]},
    )
    assert response.status_code == 503


def test_tls_expiry_findings_have_direct_evidence_and_high_confidence(client, monkeypatch):
    monkeypatch.setenv("GALEON_ACTIVE_CHECKS_ENABLED", "true")
    now = datetime.now(timezone.utc)
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-tls",
            "active_checks_enabled": True,
            "active_window_start": (now - timedelta(minutes=5)).isoformat(),
            "active_window_end": (now + timedelta(hours=1)).isoformat(),
        },
    ).json()
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{created['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    with connection() as conn:
        conn.execute(
            """
            INSERT INTO assets
                (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
            VALUES ('asset-tls', 'tenant-a', ?, 'www.example.com', 'test', 'now', 'now')
            """,
            (created["id"],),
        )
    expiry = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    monkeypatch.setattr(
        assets_router,
        "validate_host",
        lambda hostname, root: {
            "hostname": hostname,
            "dns": {"status": "resolved", "addresses": ["93.184.216.34"]},
            "services": [
                {
                    "scheme": "https",
                    "port": 443,
                    "status": "responded",
                    "tls": {
                        "expires_at": expiry,
                        "sha256_fingerprint": "certificate-fingerprint",
                        "issuer": "Test CA",
                        "hostname_matches": True,
                    },
                }
            ],
        },
    )
    response = client.post(
        f"/v1/scopes/{created['id']}/validate",
        headers=auth("galeon-test-a"),
        json={"asset_ids": ["asset-tls"]},
    )
    assert response.status_code == 200
    findings = client.get("/v1/findings", headers=auth("galeon-test-a")).json()
    assert len(findings) == 1
    assert findings[0]["confidence"] == "high"
    assert findings[0]["evidence"]["certificate_sha256"] == "certificate-fingerprint"


def test_mismatched_tls_certificate_is_not_promoted_to_a_finding(client, monkeypatch):
    monkeypatch.setenv("GALEON_ACTIVE_CHECKS_ENABLED", "true")
    now = datetime.now(timezone.utc)
    created = client.post(
        "/v1/scopes",
        headers=auth("galeon-test-a"),
        json={
            "domain": "example.com",
            "authorization_confirmed": True,
            "authorization_reference": "ticket-mismatched-tls",
            "active_checks_enabled": True,
            "active_window_start": (now - timedelta(minutes=5)).isoformat(),
            "active_window_end": (now + timedelta(hours=1)).isoformat(),
        },
    ).json()
    monkeypatch.setattr(scopes_router, "verify_dns_challenge", lambda domain, challenge: True)
    assert client.post(
        f"/v1/scopes/{created['id']}/verify", headers=auth("galeon-test-a")
    ).status_code == 200
    with connection() as conn:
        conn.execute(
            """
            INSERT INTO assets
                (id, tenant_id, scope_id, hostname, source, first_seen_at, last_seen_at)
            VALUES ('asset-mismatch', 'tenant-a', ?, 'www.example.com', 'test', 'now', 'now')
            """,
            (created["id"],),
        )
    monkeypatch.setattr(
        assets_router,
        "validate_host",
        lambda hostname, root: {
            "hostname": hostname,
            "dns": {"status": "resolved", "addresses": ["93.184.216.34"]},
            "services": [
                {
                    "scheme": "https",
                    "port": 443,
                    "status": "responded",
                    "tls": {
                        "expires_at": (
                            datetime.now(timezone.utc) + timedelta(days=10)
                        ).isoformat(),
                        "sha256_fingerprint": "default-certificate",
                        "hostname_matches": False,
                    },
                }
            ],
        },
    )
    response = client.post(
        f"/v1/scopes/{created['id']}/validate",
        headers=auth("galeon-test-a"),
        json={"asset_ids": ["asset-mismatch"]},
    )
    assert response.status_code == 200
    assert client.get("/v1/findings", headers=auth("galeon-test-a")).json() == []
