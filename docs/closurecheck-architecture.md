# ClosureCheck architecture

ClosureCheck should begin as a ticket-verification product, not as a broader
scanner rewrite. Its first milestone is a read-only CSV reconciliation that
compares ticket closures with the latest evidence and reports discrepancies.
It should not launch network scans in that milestone.

## Service choices

- **API:** FastAPI remains the control plane for tenant authentication, imports,
  audit requests, and report retrieval.
- **Database:** Appwrite TablesDB is the planned hosted system of record for
  tenants, imported findings, tickets, checks, evidence, reports, audit events,
  and durable job state. Keep tenant IDs on every row and enforce tenant filters
  in the service. Keep the Appwrite API key on the server only.
- **Primary task execution:** Use Appwrite Functions for small, bounded,
  asynchronous reconciliation and evidence-check jobs. The API should persist a
  job record before requesting an asynchronous function execution. Functions
  should receive a job ID, load their inputs from TablesDB, process a bounded
  chunk, and persist their result and status.
- **Valkey:** Use Valkey for short-lived cache entries, rate limits, and optional
  coordination where the API and worker can both reach it. It is not the
  authoritative store for jobs or evidence. Appwrite Function connectivity to
  an external Valkey service has not been verified, so Functions must not
  require Valkey to complete a job.
- **Self-hosted worker fallback:** If Functions' resource or execution limits
  become restrictive, use ARQ with Valkey as the self-hosted async worker and
  queue. ARQ is the chosen lightweight Celery alternative for this role. Treat
  delivery as at-least-once: jobs need stable IDs, idempotent writes, and
  persisted progress so retries do not duplicate outcomes.

Do not run ARQ and Appwrite Functions as competing primary queues. Keep the
worker interface replaceable, while selecting one execution backend per
deployment.

## Appwrite Free plan fit

Appwrite Functions are available on the Free plan and support asynchronous
executions, so they can replace a continuously running Celery worker for
low-volume, event-driven jobs. The Free plan's default function runtime is
512 MB and 0.5 CPU, with 100 GB-hours per month shared by builds and execution.
Function execution time can be configured up to 900 seconds. Free-plan
scheduled intervals have a 60-minute minimum; this does not prevent an API or
event from triggering an asynchronous execution.

That is suitable for CSV reconciliation and short, chunked, low-impact checks,
not for long-running scanner fleets or bundled heavyweight toolchains. Monitor
the shared execution budget and split work into bounded chunks. No Appwrite
project or credentials are configured in this repository, so live quota,
egress, and integration behavior have not been tested.

## Job and evidence rules

1. Persist the requested operation and its immutable input reference before
   dispatch. Return a job ID to the caller.
2. Dispatch only the job ID; workers reload and validate the tenant, scope, and
   authorization state before doing work.
3. Use a deterministic idempotency key for each logical check and store
   evidence with its source, observation time, and check version.
4. Persist progress and terminal errors in Appwrite. A failed queue dispatch
   must remain visible as a failed or retryable job, not a success response.
5. Keep CSV reconciliation read-only. Add active checks only in a later,
   separately approved milestone and preserve the existing authorization and
   network-safety controls.

## Delivery order

1. Import findings and tickets from two CSV files and emit an evidence-linked
   discrepancy report without scanning.
2. Persist imports, reconciliation runs, and reports in Appwrite TablesDB.
3. Add Appwrite Function execution for bounded asynchronous jobs, with stable
   job IDs and retry-safe writes.
4. Add optional Valkey rate limiting/cache and an ARQ deployment profile only
   when self-hosted workers are needed.
5. Expand sources and active checks only after the discrepancy workflow and
   authorization controls are validated.

## Current repository status

The existing FastAPI prototype still uses SQLite and synchronous domain
discovery/validation. It is not yet a ClosureCheck implementation, does not yet
use Appwrite or Valkey, and does not yet have a task queue. The stack above is
the implementation decision for the next phase; it is not a claim that the
cloud migration has already been completed.

## References

- [Appwrite Functions](https://appwrite.io/docs/products/functions)
- [Appwrite Functions development](https://appwrite.io/docs/products/functions/develop)
- [Appwrite pricing](https://appwrite.io/pricing)
- [ARQ documentation](https://arq-docs.helpmanual.io/)
- [Valkey Python client](https://github.com/valkey-io/valkey-py)
