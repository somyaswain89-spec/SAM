# Render staging deployment

The root `render.yaml` describes a staging stack in the Ohio region: a public Nginx frontend, a private FastAPI service, a Celery worker, a Celery Beat scheduler, Render PostgreSQL, and private Render Key Value for Redis. PostgreSQL and Redis accept only private-network connections. The API migrations run as a pre-deploy command. Render receives application logs from container stdout/stderr; the frontend health probe uses `/healthz`, and the private API receives Render's TCP health probe.

## Deployment gate: shared upload storage

Do not deploy this Blueprint for feature acceptance until file processing is moved from `UPLOAD_DIR` to shared object storage. SAM currently writes import uploads and export files to a local filesystem path used by both API and worker. Render persistent disks attach to one service and cannot be mounted by both API and worker. An API-only disk would make imports/exports fail in the worker; independent disks would lose access across services. Implement and test an S3-compatible storage adapter (upload staging, worker reads, export writes/downloads, retention and deletion) before enabling import/export on Render. Configure a private bucket and least-privilege credentials through Render secrets; do not commit them.

Qualys, ServiceNow, Cert Spotter, SMTP, and optional AI credentials are intentionally not included. Add them only after customer approval and staging endpoint validation. The account bootstrap email/password are `sync: false` prompts during initial Blueprint creation and must be unique staging credentials.

## Render setup

1. Sign in to the Render Dashboard with the GitHub account that has access to `somyaswain89-spec/SAM`.
2. Create a Blueprint from the repository, select branch `enterprise-transformation`, and use the repository-root `render.yaml`.
3. Review the resource plan and billing before provisioning. The Blueprint uses paid compute, PostgreSQL, and persistent Key Value. Stop if Render requires payment/account approval; do not bypass the billing prompt.
4. Set unique one-time bootstrap administrator credentials through Render's protected environment variable prompts. Do not reuse any production password.
5. Keep staging gated until the shared object-storage adapter described above exists. The current branch is not ready to enable durable import/export on the multi-service Render stack.
6. After staging is explicitly provisioned, apply Alembic migrations via the API pre-deploy command and check `/healthz`, API readiness, login, private database/Redis connections, worker/Beat health, and logs. Validate persistence after a service restart before any customer acceptance.
7. Only after the deployment is healthy, run the five-role staging account operation below. The API never creates these users at startup. The command needs the Render API shell for the deployed `sam-staging-api` service. It requires the service's existing `APP_ENV=production`, `SAM_MODE=staging`, PostgreSQL `DATABASE_URL`, and `LOAD_SAMPLE_DATA=false` values:

   ```sh
   umask 077
   mkdir -p /tmp/sam-staging
   chmod 700 /tmp/sam-staging
   python /app/scripts/provision-staging-accounts.py \
     --confirm-staging \
     --credentials-file /tmp/sam-staging/role-credentials.json
   ```

   The command generates five distinct passwords and writes the credentials with mode `0600`; it prints account count and path only. A deployment operator must view the private file in that authorized shell, enter the credentials into the organization's password manager, and delete the temporary file. Do not copy the contents into Git, chat, ticket text, build logs, or this report. To scope the owner account to specific existing staging assets, add one `--owner-asset ASSET_ID` argument per approved asset. The tool refuses role reassignment or silent password reset. `--rotate-existing` is a separate explicit operation; password changes revoke the account's active access and refresh sessions.
8. Sign in once as each role. Verify the Application Owner sees only assigned assets and cannot write; lifecycle tab visibility and API denial for Auditor/Owner; Analyst read-only notification actions; and administrator/security-administrator delivery controls.
9. Run scanner/CMDB and other provider checks only with approved sandbox credentials. Record tenant-specific mapping and actual provider responses. SMTP and CMDB `succeeded` states must come from positive provider results.
10. Obtain explicit customer approval before creating or promoting any production Blueprint. Use separate production database, queue, secrets, bucket, and service names.

The staging account command is included in the backend image. It has a repeatability, password uniqueness, file-permission, and asset-assignment unit test. Render's authenticated Blueprint validation, billing approval, service creation, credential provisioning, and hosted login checks have not been performed from this workspace. Do not treat this document or the Blueprint as evidence of a live deployment.
