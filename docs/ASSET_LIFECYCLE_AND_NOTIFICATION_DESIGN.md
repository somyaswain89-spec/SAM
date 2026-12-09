# Asset lifecycle and notification centre

## User access

`/lifecycle-notifications` is a dedicated route and navigation tab for Administrator, Security Administrator, and Analyst. The API independently enforces the same reader set. Administrator and Security Administrator can acknowledge a notification and request a delivery retry; Analyst is read-only. Auditor and Application Owner receive `403` from the centre API and are redirected away by the UI. Application Owners use `/owner/notifications`, which is filtered by their assigned assets and recipient email; owner APIs do not accept lifecycle writes.

## Persistent records and event origins

`asset_lifecycle_events` is the durable history. The `record_lifecycle_event` service writes an idempotent event and the recipient outbox rows in the caller's database transaction. The event distinguishes inventory creation (`create`) from an explicit onboarding transition (`onboard`) and decommission (`decommission`). New registrations never imply that onboarding completed.

Current event sources are:

- Manual SAM asset creation and SAM onboarding/decommission operations.
- CSV inventory imports.
- Qualys VMDR and legacy ServiceNow inventory synchronization when a new asset is inserted.
- Administrator-approved passive certificate-transparency candidate promotion. The asset stays `Pending Verification` until independently onboarded.
- Inbound CMDB create, onboard, and decommission changes after webhook verification and idempotency checks.
- Migration baseline records for pre-existing assets that had no lifecycle history. These are labeled `baseline`; the reason states that older transitions are unavailable. They do not create retrospective email notifications.
- Clearly synthetic creation events for the isolated local QA sample inventory.

The CMDB path stores an outbox row in the same transaction as SAM changes. Inbound events use timestamped HMAC signatures, replay protection, provider event IDs, external record references, correlation IDs, and three-way conflict records. A provider response is marked `succeeded` only after the adapter returns a reference. No configured provider remains `awaiting_configuration`.

## Notification records and delivery

Each event gets a separate notification record for every active Administrator, Security Administrator, and assigned active Application Owner. When SMTP is not configured, records explicitly remain `awaiting_configuration`; SAM does not claim that mail was delivered. Owner recipients can see only their assigned asset notices in the owner portal.

Delivery attempts are appended in `lifecycle_notification_attempts`. Current states include queued, running, sent, awaiting configuration, retry scheduled, failed, dead letter, and no recipient. Workers use bounded exponential backoff (four retries after the initial attempt), sanitize stored error text, record each attempt in the tamper-evident audit chain, and recover stale running/queued rows through the 60-second Celery Beat sweep. Retrying from the UI is rejected until SMTP is configured. A retry reuses the existing notification; it does not create a second event or recipient row.

The page polls the persisted API every 10 seconds. It supports text, action, source, delivery status, CMDB sync status, and time-range filters; pagination; manual refresh; acknowledgement; and expandable delivery-attempt/correlation history. It shows event and notification history from the database after login, refresh, and service restart. UI polling is not an in-memory event store.

## API

- `GET /api/v1/lifecycle-notifications`: paginated operational feed; filters `q`, `action`, `source_system`, `status`, `cmdb_status`, `since`, and `until`.
- `POST /api/v1/lifecycle-notifications/{id}/acknowledge`: Administrator/Security Administrator only; requires an idempotency key and writes an audit entry.
- `POST /api/v1/lifecycle-notifications/{id}/retry`: Administrator/Security Administrator only; requires configured SMTP and an idempotency key.
- `GET /api/v1/assets/{asset_id}/lifecycle`: authenticated lifecycle history.
- `GET /api/v1/owner/notifications`: assigned-asset owner feed, enforced server-side.
- `POST /api/v1/assets/{asset_id}/lifecycle`: authorized SAM onboarding/decommission with a durable CMDB outbox event.

## Migrations and operational checks

Apply schema changes before starting the application:

```sh
uv run alembic -c alembic.ini upgrade head
```

The `f31c75b42c91` migration enforces the five-role constraint, safely maps legacy Viewer users to **inactive Auditor** accounts with a migration record, adds event/source and delivery history columns, creates delivery-attempt storage, and adds baseline history for older inventory. It never turns Viewer accounts into Application Owners. Verify database backups before a production migration; downgrade removes the role/attempt metadata and is not a substitute for restoring a pre-upgrade backup.

QA checks exercise create/onboard/decommission, duplicate requests, import and provider intake, owner isolation, CMDB inbound events, delivery attempt state, role restrictions, and migration of a legacy Viewer plus pre-existing asset. SMTP, a real ServiceNow/CMDB tenant, Redis worker recovery, and PostgreSQL concurrency still require staging credentials and infrastructure; SQLite contract tests do not establish those external checks.
