# CMDB synchronization

SAM records inventory changes in `cmdb_sync_events` in the same database transaction as the asset change. Celery delivers committed events; the scheduled outbox recovery task re-dispatches queued, due retry, or expired worker-lease records. Provider errors are retained as visible event states and do not mark an unconfirmed provider write as successful.

## Modes

- `CMDB_PROVIDER=none`: retain outbound events as `awaiting_configuration`; no provider calls are made.
- `CMDB_PROVIDER=sandbox`: use the isolated `cmdb_sandbox_assets` table in development or QA. This mode is disabled in production and does not contact ServiceNow.
- `CMDB_PROVIDER=servicenow`: use the ServiceNow Table API. Outbound writes require `SERVICENOW_CMDB_WRITE_ENABLED=true`, the separate CMDB writer username/password, and a valid HTTPS ServiceNow base URL.

Inbound events are provider-independent and enter through `POST /api/v1/integrations/cmdb/webhook`. Set a random `CMDB_WEBHOOK_SECRET` with at least 32 characters and enable `CMDB_INBOUND_ENABLED`. Sign the exact UTF-8 request bytes with HMAC-SHA256 over `<unix_timestamp>.<request_body>`. Send the timestamp in `X-CMDB-Timestamp` and the signature as `sha256=<lowercase_hex>` in `X-CMDB-Signature`. Timestamps outside a five-minute window are rejected. Provider event IDs are idempotent; reusing an ID with different content returns a conflict.

## Mapping and ownership

`CMDB_FIELD_MAPPING` maps SAM inventory fields to fields in the provider payload/table. `CMDB_SERVER_TABLE` and `CMDB_WEBSITE_TABLE` choose ServiceNow tables. Table and field names are restricted to safe identifier characters. ServiceNow record references must be 32-character `sys_id` values.

The default CMDB-owned fields are `name,kind,classification,owner,environment,criticality,status`. Configure `CMDB_EXTERNAL_OWNED_FIELDS` to match the customer's source-of-truth agreement. The first inbound snapshot establishes a baseline. A later one-sided CMDB update to a CMDB-owned field is applied. Concurrent edits, or a CMDB edit to a SAM-owned field, create a reconciliation record instead of silently overwriting data. An administrator or security administrator must explicitly keep SAM values or apply the CMDB snapshot.

## Operations

Administrators and security administrators can inspect `/api/v1/integrations/cmdb/status`, `/events`, and `/reconciliations`; test provider connectivity; retry failed/dead-letter/unconfigured outbound events; and resolve conflicts. The Integrations page presents these operations and identifies sandbox mode explicitly.

ServiceNow credentials and provider field/table compatibility must be supplied and tested in the target environment. SAM's sandbox tests prove internal event persistence, validation, idempotency, conflict review, and retry behavior; they do not prove connectivity to a customer's live ServiceNow instance.
