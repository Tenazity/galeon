from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    token_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE (id, tenant_id)
);

CREATE TABLE IF NOT EXISTS scopes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    kind TEXT NOT NULL CHECK (kind = 'domain'),
    value TEXT NOT NULL,
    challenge TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'verified', 'expired', 'revoked')),
    authorization_reference TEXT NOT NULL,
    authorized_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    passive_lookup_approved INTEGER NOT NULL DEFAULT 0,
    sslmate_lookup_approved INTEGER NOT NULL DEFAULT 0,
    commoncrawl_lookup_approved INTEGER NOT NULL DEFAULT 0,
    active_checks_enabled INTEGER NOT NULL DEFAULT 0,
    active_window_start TEXT,
    active_window_end TEXT,
    excluded_domains_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    verified_at TEXT,
    UNIQUE (id, tenant_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_scope
    ON scopes(tenant_id, kind, value)
    WHERE state IN ('pending', 'verified');

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    scope_id TEXT NOT NULL REFERENCES scopes(id),
    hostname TEXT NOT NULL,
    source TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    FOREIGN KEY (scope_id, tenant_id) REFERENCES scopes(id, tenant_id),
    UNIQUE (id, tenant_id),
    UNIQUE (scope_id, hostname)
);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    asset_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value_json TEXT NOT NULL,
    source TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (asset_id, tenant_id) REFERENCES assets(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    asset_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    evidence_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'accepted', 'resolved', 'false_positive')),
    disposition TEXT,
    disposition_expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (asset_id, tenant_id) REFERENCES assets(id, tenant_id),
    UNIQUE (tenant_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    api_key_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (api_key_id, tenant_id) REFERENCES api_keys(id, tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_scopes_tenant ON scopes(tenant_id);
CREATE INDEX IF NOT EXISTS idx_assets_tenant ON assets(tenant_id);
CREATE INDEX IF NOT EXISTS idx_observations_tenant ON observations(tenant_id);
CREATE INDEX IF NOT EXISTS idx_findings_tenant_status ON findings(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_action_time
    ON audit_log(tenant_id, action, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_action_time
    ON audit_log(action, created_at);
"""


def database_path() -> Path:
    return Path(os.environ.get("GALEON_DB_PATH", "galeon.db")).expanduser().resolve()


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def initialize_database() -> None:
    with connection() as conn:
        conn.executescript(SCHEMA)
        scope_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(scopes)").fetchall()
        }
        if "sslmate_lookup_approved" not in scope_columns:
            conn.execute(
                "ALTER TABLE scopes ADD COLUMN sslmate_lookup_approved "
                "INTEGER NOT NULL DEFAULT 0"
            )
        if "commoncrawl_lookup_approved" not in scope_columns:
            conn.execute(
                "ALTER TABLE scopes ADD COLUMN commoncrawl_lookup_approved "
                "INTEGER NOT NULL DEFAULT 0"
            )
