from __future__ import annotations

import hashlib

from app.cli import create_tenant, revoke_api_key
from app.infrastructure.database import connection


def test_tenant_provisioning_stores_only_a_hash(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GALEON_DB_PATH", str(tmp_path / "cli.db"))

    create_tenant("Example MSP customer", "bootstrap")

    output = capsys.readouterr().out
    token = next(line.split(": ", 1)[1] for line in output.splitlines() if line.startswith("API key (shown once): "))
    with connection() as conn:
        tenant = conn.execute("SELECT id, name FROM tenants").fetchone()
        key = conn.execute(
            "SELECT tenant_id, token_hash FROM api_keys"
        ).fetchone()
    assert tenant["name"] == "Example MSP customer"
    assert key["tenant_id"] == tenant["id"]
    assert key["token_hash"] == hashlib.sha256(token.encode()).hexdigest()
    assert token not in key["token_hash"]
    key_id = next(
        line.split(": ", 1)[1]
        for line in output.splitlines()
        if line.startswith("API key ID: ")
    )
    revoke_api_key(key_id)
    with connection() as conn:
        revoked = conn.execute(
            "SELECT revoked_at FROM api_keys WHERE id = ?", (key_id,)
        ).fetchone()
    assert revoked["revoked_at"] is not None
