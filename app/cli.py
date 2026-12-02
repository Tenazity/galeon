from __future__ import annotations

import argparse
import hashlib
import secrets
from uuid import uuid4

from app.infrastructure.database import connection, initialize_database
from app.shared.authorization import iso_now


def create_api_key(tenant_id: str, key_label: str) -> None:
    initialize_database()
    api_key_id = str(uuid4())
    token = f"galeon_{secrets.token_urlsafe(32)}"
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = iso_now()
    with connection() as conn:
        tenant = conn.execute("SELECT id FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
        if tenant is None:
            raise ValueError("Tenant does not exist.")
        conn.execute(
            """
            INSERT INTO api_keys (id, tenant_id, token_hash, label, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (api_key_id, tenant_id, token_hash, key_label, now),
        )
    print(f"Tenant ID: {tenant_id}")
    print(f"API key ID: {api_key_id}")
    print(f"API key label: {key_label}")
    print(f"API key (shown once): {token}")


def create_tenant(name: str, key_label: str) -> None:
    initialize_database()
    tenant_id = str(uuid4())
    with connection() as conn:
        conn.execute(
            "INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?)",
            (tenant_id, name, iso_now()),
        )
    create_api_key(tenant_id, key_label)


def revoke_api_key(api_key_id: str) -> None:
    initialize_database()
    with connection() as conn:
        cursor = conn.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (iso_now(), api_key_id),
        )
        if cursor.rowcount == 0:
            raise ValueError("Active API key was not found.")
    print(f"Revoked API key: {api_key_id}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="galeon")
    subparsers = parser.add_subparsers(dest="command", required=True)
    tenant = subparsers.add_parser("create-tenant", help="Create a tenant and API key")
    tenant.add_argument("--name", required=True)
    tenant.add_argument("--key-label", default="initial")
    key = subparsers.add_parser("create-api-key", help="Create a tenant API key")
    key.add_argument("--tenant-id", required=True)
    key.add_argument("--label", required=True)
    revoke = subparsers.add_parser("revoke-api-key", help="Revoke an API key")
    revoke.add_argument("--key-id", required=True)
    args = parser.parse_args()
    if args.command == "create-tenant":
        create_tenant(args.name, args.key_label)
    elif args.command == "create-api-key":
        create_api_key(args.tenant_id, args.label)
    elif args.command == "revoke-api-key":
        revoke_api_key(args.key_id)


if __name__ == "__main__":
    main()
