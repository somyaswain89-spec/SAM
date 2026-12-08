# Asset lifecycle and notification design

## Current implementation

SAM now records lifecycle transitions in `asset_lifecycle_events`. The table references the asset and initiating user, stores the before/after status and reason, and enforces one idempotency key per asset. `POST /api/v1/assets/{asset_id}/lifecycle` changes the asset status and inserts the event within the same request transaction. The transition is also recorded in the existing tamper-evident audit chain. `GET /api/v1/assets/{asset_id}/lifecycle` returns paginated history (limit/offset).

Supported transitions are:

| Action | Allowed source state | Result |
| --- | --- | --- |
| `onboard` | `Discovered`, `Pending Verification` | `Active` |
| `decommission` | `Active`, `Monitored` | `Retired` |

Invalid transitions return `409`; unknown assets return `404`; writes require `admin`, `security_admin`, or `analyst`. Replays with the same key and request return the original event. Reusing a key for different content returns `409`.

## Persistence and migration

Migration `bc13e57a9c20` adds the history table without changing or deleting existing asset data. Asset deletion is restricted by the foreign key while lifecycle records exist. The integration suite applies migrations to isolated databases; direct Alembic upgrade against the pre-existing local SQLite file was not validated because that file contains tables without matching migration history. It was left untouched.

## Not implemented or not verified

- Automatic onboarding event creation from manual, CSV, or scanner imports.
- Decommission approval workflow, recovery, retention policy, and lifecycle search/export.
- Notification outbox, delivery records, retry tracking, and notification centre.
- Transactional outbox for async notification delivery.
- PostgreSQL concurrency behavior for simultaneous transitions.
- Application Owner object-level filtering and read-only portal.
- Real email/provider delivery.

Do not interpret a persisted lifecycle event as a delivered notification. Notification delivery remains unimplemented pending the outbox and provider work.
