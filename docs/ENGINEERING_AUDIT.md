# SAM engineering audit and implementation plan

Historical audit date: 2026-11-24. This document records the earlier implementation audit and its evidence snapshot; it is not current. Use [the current enterprise transformation report](ENTERPRISE_TRANSFORMATION_REPORT.md) for the latest branch state, verification evidence, and remaining work. Neither report is a production-readiness certification.

## Audit findings before transformation

- The previous frontend combined its interface, routing, dashboard calculations, fixture fallbacks, analyst guidance, and simulated actions inside an HTML page with large inline CSS/JavaScript blocks.
- Some browser operations reported success from local state without durable server confirmation. Browser storage was used for authentication state.
- FastAPI endpoints existed, but a number of routes owned SQL and calculations directly. PostgreSQL deployment, schema evolution, asynchronous import/export, and production runbooks were absent or incomplete.
- Security controls were inconsistent: legacy password hashing and token lifecycle, account lockout, audit-chain integrity, upload validation, API-wide error contracts, and rate limiting needed engineering work.
- Scanner, CMDB, mail, WAF, and infrastructure containment systems had no validated customer-configured connector. Their behavior must not be represented as connected until real requests succeed.
- Local start failures were caused by server processes/ports during previous QA work; a repeatable local QA launcher is now provided alongside the Compose deployment.

## Current architecture in code

```mermaid
flowchart LR
  UI[React + TypeScript + Vite] --> API[FastAPI /api/v1]
  API --> SVC[Services]
  SVC --> REPO[SQLAlchemy repositories]
  REPO --> PG[(PostgreSQL)]
  API --> Redis[(Redis)]
  Redis --> Celery[Celery worker]
  Celery --> PG
  API --> Uploads[(Shared uploads volume)]
  Celery --> Uploads
  API --> Integrations[Connector boundary]
  Integrations -. source credentials and tenant mapping .-> Sources[Qualys / ServiceNow / containment providers]
```

## Implemented in this worktree

- React/Vite application shell, routed login/password-reset and feature pages, strict TypeScript compiler options, centralized fetch client, refresh-cookie/CSRF handling, loading/error states, and light responsive styling.
- FastAPI app composition, versioned `/api/v1` routes plus temporary `/api` compatibility routes, request IDs, JSON logs, consistent error envelopes, security headers, liveness/readiness routes, and production startup assertions.
- SQLAlchemy engine/session factory, relational ORM tables, repositories/services across production API features, and nine Alembic revisions. Application startup checks that the database is at the current Alembic head; it does not create or upgrade schema. Production API routes, startup bootstrap, and QA seeding use SQLAlchemy rather than a DB-API compatibility adapter.
- Argon2id password hashing with legacy PBKDF2 verification/rehash, short-lived JWT access sessions with revocation, rotating one-time refresh sessions in HttpOnly cookies, CSRF token check, persisted login lockout, password reset token storage and session invalidation, and role checks on sensitive routes.
- Admin-only account management UI and APIs now list paginated users, create accounts idempotently, deactivate/reactivate access, and change roles. Deactivation and role changes revoke access and refresh sessions; self-deactivation and self-role changes are refused, and sensitive changes write tamper-evident audit events. Server-side role checks protect the endpoints.
- Hash-linked audit events with a persisted chain head, transaction-scoped chain locking, and service-backed audit verification.
- Queue-backed import/export jobs, CSV/XLSX parsing limits, configurable mapping, row validation, duplicate detection, row-error reports, formula-safe CSV exports, per-user/admin job access, and shared API/worker files in Docker Compose.
- Asset-import retries preserve their staged input on transient I/O failures and replay rows committed by the same job idempotently, avoiding duplicate assets/audit events after a worker interruption.
- Dockerfiles, PostgreSQL/Redis Compose services, migration one-shot service, API/worker readiness probes, non-root API container, environment example, CI workflow scaffolding, backup/restore scripts, and operational documentation.
- `scripts/run-local-qa.sh` starts the migrated SQLite QA API and Vite client together, checks readiness, prints local QA credentials, and runs actual background task code inline only in a local development mode.
- Configurable Qualys VMDR and ServiceNow CMDB read adapters with connection checks, bounded pagination, authentication, retry handling, field normalization, stable-ID upserts, Celery sync execution, and persisted run history. A separate opt-in ServiceNow incident writer now records idempotency and correlation state, checks for existing incidents before a single POST, stores external references, and reconciles uncertain outcomes. External containment still requires a configured infrastructure provider and never claims execution until one confirms it.
- Authorized passive external-domain discovery through the SSLMate Cert Spotter CT API, with strict provider origin, token-based auth, bounded response sizes/timeouts/pages, pagination, root-domain scoping, persisted authorization attestations, scheduled worker runs, unique active-run protection, durable run status, audit events, and analyst-reviewed hostname candidates. Only accepted candidates become external-facing website inventory records; no active host probing is performed. The integration requires a configured Cert Spotter token and customer authorization.
- Optional OpenAI Responses API analyst adapter, disabled unless both provider enablement and SAM data-sharing approval are explicit. It sends the current question, up to four prior chat turns, bounded inventory summaries, and prioritized finding metadata; excludes raw finding evidence and provider credentials; checks provider completion state; and labels rule-based fallback answers if the provider is unavailable. Provider credentialing, data-policy approval, and tenant QA remain outstanding.
- Approval-controlled containment now exposes a role-protected, read-only impact preview from current asset and dependency records before the requester confirms quarantine or release. The preview distinguishes the expected effect and recorded facts from unrecorded service/customer impact; a change in asset or action clears the acknowledgement. The request still waits for an independent approval and a configured provider before any external action.
- Governance now has a first-class request and approval page instead of a read-only JSON view. It supports asset/finding-scoped time-bounded exceptions, reason validation, reviewer notes, status filters, pagination, and independent approvals; API role and self-review rules remain authoritative. Exception and containment review decisions also replay safely by idempotency key.
- Asset and finding create/update/state APIs, account creation/status changes, exception/workflow/containment actions, and import/export jobs now store and replay successful results for scoped idempotency keys; mismatched bodies return `409`, and regression tests confirm replay does not duplicate operations. The React mutation helpers retain keys across auth-refresh retry. A daily Celery retention task bounds stored idempotency responses and clears abandoned local-operation claims while preserving recent work and separate audit history. Generic asset edits cannot claim provider-confirmed quarantine.
- CISA KEV and FIRST EPSS adapters with HTTPS-only bounded reads, feed schema/count validation, CVE normalization, EPSS score validation, persisted latest snapshots, impact joins, risk-score enrichment, an administrator-triggered sync, and a daily Celery Beat schedule. The worker has a separate outboun