from __future__ import annotations

import sqlite3

from app.infrastructure.database import initialize_database


def test_initialize_database_adds_sslmate_consent_to_existing_database(
    tmp_path, monkeypatch
):
    database_path = tmp_path / "legacy.db"
    monkeypatch.setenv("GALEON_DB_PATH", str(database_path))
    with sqlite3.connect(database_path) as conn:
        conn.execute(
            """
            CREATE TABLE scopes (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                state TEXT NOT NULL,
                UNIQUE (id, tenant_id)
            )
            """
        )

    initialize_database()
    initialize_database()

    with sqlite3.connect(database_path) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(scopes)")}
    assert "sslmate_lookup_approved" in columns
    assert "commoncrawl_lookup_approved" in columns
