# SAM roles and Application Owner access

SAM supports exactly five application roles: Administrator (`admin`), Security Administrator (`security_admin`), Analyst (`analyst`), Auditor (`auditor`), and Application Owner (`application_owner`). Backend schemas, user APIs, UI selectors, and the database check constraint enforce these values. Viewer is rejected for new accounts. The `f31c75b42c91` migration preserves legacy Viewer identity and password data, records the conversion, and disables the account as Auditor pending an explicit administrator decision. It does not grant Application Owner access.

## Effective high-level access

The table summarizes the currently enforced product boundaries; each API route remains the source of authorization.

| Capability | Administrator | Security Administrator | Analyst | Auditor | Application Owner |
| --- | --- | --- | --- | --- | --- |
| User create, status, or role administration | Yes | No | No | No | No |
| Asset inventory read | Yes | Yes | Yes | No general inventory API | Assigned assets only |
| Asset create/edit and lifecycle transition | Yes | Yes | Yes | No | No |
| Finding and operational risk views | Yes | Yes | Yes | No general finding API | Assigned assets only |
| Lifecycle history | All authorized assets | All authorized assets | All authorized assets | No lifecycle API | Assigned assets only |
| Lifecycle Notifications centre | View, acknowledge, retry | View, acknowledge, retry | View only | Denied | Denied |
| Owner notification feed | N/A | N/A | N/A | Denied | Own assigned assets only |
| Exception/workflow/containment request | Yes | Yes | Yes, request only where route allows | Read oversight where route allows | Denied |
| Approval/review | Yes, with independent-review rules | Yes, with independent-review rules | No administrative review | Read-only audit/oversight routes | No |
| Audit log and chain verification | Yes | Yes | No | Yes | No |
| Import/export administration | Yes | Yes | Own operational jobs | Read oversight where permitted | No |
| AI Security Analyst | Authenticated questions | Authenticated questions | Authenticated questions | Authenticated questions | Read-only context scoped to assigned assets |

The Auditor role retains its specific audit, import/export oversight, and approved governance-read permissions; it is not granted the new lifecycle centre. Sensitive endpoints use server-side `require_roles` dependencies. Hiding a navigation item does not grant or revoke API rights.

## Application Owner access guide

Administrators assign an asset to an active Application Owner using `assigned_owner_user_id`. Owner APIs add that owner ID to every asset, finding, lifecycle, and notification query. Asset detail requests for unassigned or nonexistent assets return the same `404` result to prevent ID probing. Owner inventory and history use paginated APIs; the dashboard's compact summary is not the entire inventory.

The owner landing page is **My assets**. It shows assigned inventory, findings and remediation state, risk/SLA context, recorded compliance and exposure information, lifecycle history, and assigned-asset notifications. The AI analyst can answer questions in read-only mode; no owner route can create/update assets, change findings or policies, approve requests, invoke integrations, or trigger scans. Authorization is enforced at the backend even if a user manually navigates to a route or submits a direct API request.

## QA accounts

The local script creates one independent generated password per role and saves the result in `.sam-local/role-credentials.json` with directory mode `0700` and file mode `0600`. The file is Git-ignored. The staging script is an explicit operator action; it requires the production runtime with `SAM_MODE=staging`, PostgreSQL, disabled sample data, and `--confirm-staging`. It is never called during application startup. Keep the credentials output within the private deployment shell and rotate/remove the file after secure delivery.

Permission checks are covered by backend role/API tests and the browser route journey. See [QA acceptance](QA_CHECKLIST.md) and [Lifecycle Notifications](ASSET_LIFECYCLE_AND_NOTIFICATION_DESIGN.md) for verification details. The matrix does not replace a customer-specific SSO/tenant policy review.
