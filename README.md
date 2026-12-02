# Galeon

Galeon is an authorization-first EASM prototype for MSP workflows. Its planned ClosureCheck workflow will independently compare ticket closures with current exposure evidence. The API covers domain authorization, passive certificate-transparency discovery, limited metadata validation, and evidence-backed findings. See the [open-source landscape review](docs/open-source-landscape.md) and the [ClosureCheck architecture decision](docs/closurecheck-architecture.md).

This repository is an early prototype, **not production-ready SaaS**. It currently supports verified domain scopes only and uses SQLite. ClosureCheck CSV reconciliation, Appwrite persistence, Valkey, and asynchronous workers are not implemented. IP/CIDR, cloud-account, and repository integrations; user/role management; SSO; a web UI; customer notifications; and production deployment controls are also not implemented.

## Safety and authorization

- Every scope requires an explicit authorization attestation and a DNS TXT challenge at `_galeon-verification.<domain>`. The challenge demonstrates DNS control; it does not replace the required customer authorization.
- A scope must be verified and unexpired before discovery or validation. Scope authorization expires after 90 days by default.
- `POST /v1/scopes/{scope_id}/revoke` immediately marks a scope inactive, disables its active checks, and prevents future scans. Re-authorization requires a new scope and DNS challenge.
- Active checks require an explicit timezone-aware start/end window (maximum seven days), customer-approved exclusions, and per-scope opt-in. Exclusions apply to the excluded name and its subdomains.
- Passive discovery is opt-in per provider and scope. The approved root domain is sent to the selected third-party provider (`crt.sh`, SSLMate, or Common Crawl); enable each source only when the customer accepts that disclosure. SSLMate is capped at one job per tenant and two globally per hour, with at most three pages per job. Common Crawl is capped at one job per tenant per day and two globally per hour, with at most 1,000 archive records. A response with `has_more: true` is incomplete; Common Crawl evidence is historical and does not establish that a host is currently live.
- Active checks are disabled service-wide by default and require separate per-scope opt-in. When enabled, validation is limited to public DNS resolution and one HTTP `HEAD /` request over HTTPS (443) and HTTP (80) per selected hostname. It does not follow redirects, fetch page bodies, scan arbitrary ports, or run exploit/vulnerability templates.
- Active requests pin the connection to a resolved public IP and reject a hostname if any DNS answer is non-public. TLS verification is intentionally bypassed only to collect certificate metadata; a certificate is not treated as trusted because the handshake succeeded.
- Candidate names discovered pass a label-boundary check against the verified root before being stored. Findings are based on direct evidence; TLS expiry findings are high-confidence and uncertain signals are not promoted to confirmed findings.
- Tenant API keys are stored as SHA-256 digests and shown only once by the provisioning CLI. Use HTTPS at the deployment boundary, protect the SQLite file, and do not expose this prototype directly to the internet.

## Local setup

Requires Python 3.11 or newer.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
galeon create-tenant --name "Example Customer"
```

The CLI prints a tenant ID and one-time API key. Keep the key in a secret manager; do not commit it. The SQLite database defaults to `galeon.db`. Set `GALEON_DB_PATH` to choose another location.

Create additional keys or revoke a compromised key through the local operator CLI:

```bash
galeon create-api-key --tenant-id "$GALEON_TENANT_ID" --label "analyst"
galeon revoke-api-key --key-id "$GALEON_API_KEY_ID"
```

Start the API bound to loopback:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The OpenAPI UI is available at `http://127.0.0.1:8000/docs`.

## Authorized domain workflow

Use the tenant API key from the provisioning step. Record the customer authorization reference (for example, an internal ticket ID), then create a scope:

```bash
curl -X POST http://127.0.0.1:8000/v1/scopes \
  -H "Authorization: Bearer $GALEON_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "customer.example",
    "authorization_confirmed": true,
    "authorization_reference": "AUTH-1234",
    "passive_lookup_approved": true,
    "sslmate_lookup_approved": false,
    "commoncrawl_lookup_approved": false,
    "active_checks_enabled": false
  }'
```

Publish the returned challenge as a DNS TXT record at the returned `dns_challenge_name`, then call:

```bash
curl -X POST "http://127.0.0.1:8000/v1/scopes/$GALEON_SCOPE_ID/verify" \
  -H "Authorization: Bearer $GALEON_API_KEY"
```

With the customer’s approval for `crt.sh`, discover certificate-transparency names:

```bash
curl -X POST "http://127.0.0.1:8000/v1/scopes/$GALEON_SCOPE_ID/discover" \
  -H "Authorization: Bearer $GALEON_API_KEY"
```

Review the resulting assets using `GET /v1/assets`. To enable active validation, create the scope with `active_checks_enabled: true`, an approved `active_window_start` and `active_window_end` (ISO 8601 timestamps with a timezone), and any `excluded_domains`. The window cannot exceed seven days or outlive the authorization. Also explicitly enable the service-wide gate:

For the independently approved SSLMate source, create the scope with
`sslmate_lookup_approved: true`, then call
`POST /v1/scopes/{scope_id}/discover?source=sslmate`. The response includes
`pages_fetched` and `has_more`; do not treat a partial result as complete asset
coverage. Both providers create source-attributed observations for discovered
hostnames.

For Common Crawl, set `commoncrawl_lookup_approved: true` and call
`POST /v1/scopes/{scope_id}/discover?source=commoncrawl`. It extracts only
in-scope hostnames from the latest indexed archive and stores the collection,
crawl time, and archived status (not the archived URL path). These are
historical candidates, not current reachability evidence.

`GET /v1/scopes/{scope_id}/coverage` returns per-provider approval, collection
state, observation counts/times, partial-result metadata, and separately
reported active-validation coverage. It explicitly warns that provider results
do not establish complete asset coverage.

```bash
GALEON_ACTIVE_CHECKS_ENABLED=true uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then submit selected asset IDs to `POST /v1/scopes/{scope_id}/validate`. Each request accepts at most 20 assets; the service limits each tenant to 10 active-validation requests per minute and 5 `crt.sh` lookups per hour, with local-database-backed service-wide caps of 30 active-validation requests per minute and 100 `crt.sh` lookups per hour. SSLMate and Common Crawl have the stricter source-specific caps listed above. Revoking a scope prevents subsequent targets in a batch from being checked; an individual in-progress HTTP/TLS check is bounded by socket timeouts. This prototype runs checks synchronously and has no distributed worker queue or cancellation, so keep it bound to a trusted local environment.

Findings can be listed with `GET /v1/findings` and dispositioned through `PATCH /v1/findings/{finding_id}` with a status and rationale. `accepted` and `false_positive` dispositions require a timezone-aware expiry (maximum one year); expired dispositions automatically return to `open` and are audit logged. Cross-tenant IDs return not found.

## Development

```bash
pytest
```

The next product stage is a read-only ClosureCheck CSV reconciliation, followed by Appwrite persistence and bounded asynchronous jobs. The planned worker choice and Appwrite Free plan limits are documented in the [ClosureCheck architecture decision](docs/closurecheck-architecture.md). Later stages include production identity/RBAC, safety monitoring, expanded sources, cloud and repository connectors, SSO, customer workflows, and deployment/data-retention controls. Before adding third-party tools or data sources, review their active behavior, license, API terms, data handling, and commercial integration requirements.
