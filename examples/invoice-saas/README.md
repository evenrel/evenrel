# Invoice SaaS backend example

This standalone API protects invoice reads and approvals. It stores invoice data
in a dedicated PostgreSQL database and checks authorization through EvenRel's
public HTTP API.

Follow [Create the first operator](../../README.md#create-the-first-operator)
and the [application integration guide](../../skills/evenrel-app/SKILL.md).
Register the invoice permissions, approve the public application, install it
for a customer and [issue a server API key](../../README.md#issue-application-api-keys).
Keep `agent_approval=required` on `invoice:approve`. Authenticate every business
request with a user or Agent access token issued for this application.

## Configure and run

Run the example from the repository root with the pinned Go toolchain and
PostgreSQL 17 or later. Set these values in the deployment environment or
secret store.

| Environment variable | Value |
| --- | --- |
| `INVOICE_SAAS_DATABASE_URL` | Connection URL for the dedicated business database |
| `INVOICE_SAAS_AUTH_ISSUER` | Exact issuer URL used by EvenRel when signing tokens |
| `INVOICE_SAAS_AUTH_SERVER_URL` | Root URL of the EvenRel server listener, such as `http://127.0.0.1:8081` for local development |
| `INVOICE_SAAS_CLIENT_ID` | `client_id` of the approved and installed Invoice SaaS application |
| `INVOICE_SAAS_API_KEY` | Application server key with `auth.authz:check`, `auth.audit:write`, and `allow_subject_assertion` enabled and restricted to the intended customer. The application manifest, active installation, and Agent's current authority must cover the business action. |
| `INVOICE_SAAS_AUTH_JWKS_URL` | Optional. Defaults to the issuer URL plus `/.well-known/jwks.json`. Set the actual JWKS URL for local tests or an internal reverse proxy when needed. |
| `INVOICE_SAAS_HTTP_ADDR` | Defaults to `127.0.0.1:8090`. Set this to `127.0.0.1:8091` for the examples below because the EvenRel development stack uses port 8090 for health checks. |

EvenRel URLs require HTTPS. The local example also accepts HTTP on literal
loopback IP addresses. The HTTP client rejects redirects for JWKS and requests
carrying server keys or subject tokens. Startup errors identify missing
configuration with connection URLs and keys redacted.

Start with a separate empty database and run migrations as a business database
role with permission to create tables.

```text
go run ./examples/invoice-saas/cmd/invoice-saas migrate
```

The command uses the example's own `invoice_saas_migrations` table and supports
reruns. Run it before serving an upgraded example database as well. Migrations
`0002` and `0003` create the River queue and audit delivery records. Migration
`0004` adds an index for lookup by request ID. The service uses a restricted
business role with access to its dedicated database. Grant it reads and writes
on invoices and delivery records, access to the River tables, and usage of the
corresponding sequences.

Use a customer member with `auth.groups:manage` to call
`POST /v1/spaces/{id}/groups` on the [principal API](../../openapi/principal.json).
Pass the customer Space ID and the new group's ID to the seed command.
The business database determines resource ownership for every HTTP request.

```text
go run ./examples/invoice-saas/cmd/invoice-saas seed --id inv_demo --space-id <customer_space_id> --group-id <invoice_project_group_id> --amount-cents 12345 --currency USD
go run ./examples/invoice-saas/cmd/invoice-saas serve
```

`GET /readyz` is public. It reports `204` when the business database is
reachable and `503 UNAVAILABLE` when it is unavailable. Invoice reads and
approvals check current authority in EvenRel.

The `seed` command imports demonstration data on the host and rejects
duplicate IDs. Use your business application for production invoice creation,
billing, and administration. Invoice amounts use positive integers in the
currency's minor unit. Each invoice records its version, status, and approving
member.

## Verify reads and audits

Use a disposable customer Space with two groups. Seed `inv_demo` in the invoice
project and `inv_other` in a different group outside the reader's grant. Both
invoices must already exist. Confirm that the service key has `auth.authz:check`
and `auth.audit:write`, allows subject assertions for the audit worker, and
covers both groups. Keep the server key inside the SaaS.

Run the following from the EvenRel repository root. The example uses PowerShell
7. Set the two origins and Space ID from trusted deployment configuration.
Have the secret manager provide short-lived `$invoiceToken` and `$auditToken`
values in memory. The former is the delegated reader's SaaS access token.
The latter is a separate EvenRel principal session with `auth.audit:read`
covering both groups. Do not put tokens in command arguments or log the input.

```powershell
$readCheck = @(
    '--space-id', $spaceID
    '--principal-origin', $principalOrigin
    '--invoice-origin', $invoiceOrigin
    '--invoice-id', 'inv_demo'
    '--denied-invoice-id', 'inv_other'
)
@{ access_token = $invoiceToken; audit_token = $auditToken } |
    ConvertTo-Json -Compress | go run ./cmd/evenrel verify invoice-read --json @readCheck
```

Origins must use HTTPS or HTTP on a literal loopback IP. Redirects are rejected.
The verifier uses only GET requests. The application and EvenRel record normal
audit events for these reads. No invoice is approved or changed.

Exit status 0 and `scope=invoice_read` require all five checks to pass.

| Check | Evidence |
| --- | --- |
| `anonymous_rejected` | Reading without credentials returns 401 with no invoice. |
| `authorized_read` | The delegated token reads the expected invoice in the selected Space with a decision ID. |
| `out_of_scope_rejected` | The same token receives 403 and a distinct decision ID for the other group. |
| `denial_audit` | Exactly one matching `authz.check` denial records the request, decision, permission and invoice in the other group. |
| `read_audit` | A successful `invoice.read` receipt matches the allowed request, group, application and member. |

The audit worker runs asynchronously. Only the receipt lookup is retried for
up to 10 seconds. On failure, exit status 1 carries `error.details.check`
and `error.details.next_step` in JSON mode. Check the worker and the customer
Space's audit permissions before retrying a missing receipt. A 503, redirect,
malformed response or mismatched audit fails verification. The verifier does
not introduce an outage or exercise the approval write path. Use the integration
suite for those tests and for the example's JWT and JWKS validation.

## Business requests

Obtain an access token with `aud=<INVOICE_SAAS_CLIENT_ID>`, then send the request.

```text
curl -i http://127.0.0.1:8091/invoices/inv_demo -H "Authorization: Bearer <access_token>" -H "X-Request-Id: req_invoice_read"
curl -i -X POST http://127.0.0.1:8091/invoices/inv_demo/approve -H "Authorization: Bearer <access_token>" -H "Content-Type: application/json" -H "X-Request-Id: req_invoice_approve" -d '{"expected_version":1}'
```

Keep real tokens and keys in the secret store. Use placeholders in source,
logs, and shared command records. The Go types generate the [OpenAPI
definition](openapi.json).

The service verifies JWTs with ES256 and `typ=at+jwt`. It checks the issuer,
audience, expiration, issue time, subject, and member. It retrieves public keys
by `kid` from the configured JWKS URL and caches them for five minutes. An
unknown `kid` triggers a rate-limited refresh. The service loads the invoice
and its Space and group from the business database and then calls
`POST /server/v1/authz/check` for a live decision on each request.

| Result | Business behavior |
| --- | --- |
| `200` | Return the stored invoice and the authorization decision ID in `X-Auth-Decision-Id`. |
| `401 INVALID_TOKEN` | Reject the request before calling the authorization API. Obtain an access token with the correct audience. |
| `403` with a standard denial | Leave the invoice as it was. Keep `error.details.decision_id` and use the explanation and audit records to check current permissions, scope, and the owner envelope. |
| `403 APPROVAL_REQUIRED` | Compute a SHA-256 digest of the actual invoice ID, version, amount, currency, and action, then request approval. The response includes `approval_id`, `request_digest`, and `decision_id`. |
| `403 APPROVAL_PENDING` or `APPROVAL_REJECTED` | Leave the invoice as it was and use the existing approval request to follow up on the human decision. |
| `409 CONFLICT` | The invoice was already approved or its version changed. Reload it before attempting another business action. |
| `503 UNAVAILABLE` | Leave the invoice as it was if EvenRel is unavailable, its response is invalid, or a storage operation fails. |

The approver opens `GET /v1/approvals/{id}` on the principal API using the
returned `approval_id`. Review the amount, currency, version, request digest
and delegation chain. To approve, complete step-up authentication and call
`POST /v1/approvals/{id}/approve`. Retry the original business request after
approval. EvenRel checks current authority again and consumes the approval
atomically. The example
approves the invoice at most once through a conditional update on `draft` and
`expected_version`, then records the verified member ID and approval time.

The EvenRel decision and the SaaS database write use separate transactions.
A connection loss, version conflict, or failed business write can occur after
EvenRel has consumed an approval. Read the business state and request a new
human approval when needed. The digest supports human review. The business
approval contract matches the Agent, action, and resource.

## Revocation, explanation, and audit

Use `PUT /v1/me/agents/{id}/grants` to replace the parent Agent's grants
with a set that excludes the invoice group. The child's previously issued
JWT can still pass local signature validation, and
the subsequent invoice read returns `403 OWNER_ENVELOPE_EXCLUDED`. Stopping the
parent invalidates credentials and tokens throughout that delegation tree.
Independent Agent branches retain their own authority.

Keep the `X-Request-Id` and decision ID from the business response. From the
server, call `authz.explain` with the same subject token, action, and resource
facts from the business database. The explanation provides the decision context
without consuming approval. Authorized users can query
`GET /v1/spaces/{id}/audit-logs?decision_id=...` or filter by `request_id`,
`member_id`, and `action` to correlate decisions, approvals, and delegation.
Keep subject tokens out of logs.

`serve` also starts the River audit consumer. Reads, denials, and failures use
`invoice.read` or `invoice.approve` as the event name. A successful approval
stores the invoice update, audit delivery record, and River job in one business
database transaction. If queueing fails, the transaction rolls back and the
service returns `503`. Committed events remain queued when central auditing is
temporarily unavailable and delivery resumes after restart. The consumer calls
the public `audit.write` API with application assertions derived from verified
member and user IDs. It retains only those identifiers for the assertion.
EvenRel checks the member, binding, installation, and permission again at
delivery time.

Inspect delivery status as JSON on the host. Use the last event ID as the
cursor for the next page.

```text
go run ./examples/invoice-saas/cmd/invoice-saas audit-status --limit 50
go run ./examples/invoice-saas/cmd/invoice-saas audit-status --request-id req_invoice_approve --limit 50
go run ./examples/invoice-saas/cmd/invoice-saas audit-status --request-id req_invoice_approve --after <evt_id> --limit 50
```

Use the business response's `X-Request-Id` for an exact filter. Multiple events
can share a request ID. To continue pagination, pass the same request ID and
the last event ID from the previous page. Use that request ID to query the
customer Space's public audit API and verify the central receipt by `audit_id`.

A `delivered` event has an EvenRel audit ID. `pending` covers waiting and
retrying, `failed` means River has exhausted automatic retries, and `blocked`
requires investigation of an uncertain result. `next_attempt_at` shows the
scheduled retry when one exists. Reuse the original idempotency key after a
lost or inconclusive response. Advance the recorded delivery generation only
after a confirmed replay of a failed response. EvenRel deduplicates for 24
hours. The example stops uncertain retries 23 hours after the first attempt.
A changed server URL, application, or key also stops delivery for an event
that was already attempted. Failed and blocked records remain available for
reconciliation.

Delivery uses assertions for currently valid identities. Deleting a subject,
revoking its binding, or removing installation authority can stop delivery of
older pending events. Before handling a retained failure, query EvenRel by
request ID, resource, and owner chain to establish whether a record exists.
Keep the identity, delivery key, and event record available while resolving an
uncertain result. See [Verify reads and audits](#verify-reads-and-audits) for
the commands to check the delivery record against the customer's audit log.

## Automated verification

Run these commands from the repository root with Docker available.

```text
go test -race ./examples/invoice-saas/... -count=1
go test -race ./cmd/evenrel -run '^TestEmptyDeploymentCreatesBusinessPermissionsThroughPublicEntrypoints$' -count=1
go test -race ./cmd/evenrel -run '^TestPublicOAuthInvoiceApprovalAcrossProcesses$' -count=1
make check
```

The example tests cover independent databases, rerunnable migrations, SQL query
preparation, the public CLI, JWT and JWKS validation, real HTTP requests,
fail-closed behavior, and concurrent business writes.
`TestInvoiceSaaSAuditOutbox` covers rollback on queueing failure, River
recovery after restart, lost replies, cache failure recovery, credential
changes, the idempotency window, and secret scanning. The empty-deployment
test creates an application, installation, user, parent and child Agents, and
grants through the public EvenRel API and CLI. The independent SaaS API then
checks resource group isolation, durable invoice approval, single consumption,
EvenRel outages, recovery of central audit delivery with a single success
record, and revocation auditing. Targeted failure tests use controlled HTTP
responses. The empty-deployment scenario uses the running authorization and
approval services.

The public application OAuth approval test starts two EvenRel processes and an
Invoice SaaS process with a separate database. After the customer installs the
publisher's approved application and grants authority, a parent Agent
requests approval of a draft invoice. The customer reviews the amount and
delegation chain and completes step-up. The parent resubmits the request and
saves the approval result. Both parent and child can read the approved invoice
at version 2.

The test interrupts central audit delivery for that approval, waits for a
retry to be scheduled, and restarts the SaaS service. The invoice remains
readable after recovery. The original local event has one matching central
receipt once auditing is available again.

For another invoice, the customer rejects approval through the normal
workflow. The Agent's next request receives `APPROVAL_REJECTED`. The invoice
remains a version 1 draft and the inbox gains no new request. The test pages
through local delivery records by request ID and matches the denial receipt
with the customer Space's public audit records.

The customer then grants consent again with only Agent creation authority.
Both original tokens receive `403` when reading the same invoice. The test
uses decision IDs to check explanations and public denial records on both
EvenRel instances, then queries the previous approval receipt with
`audit-status`. Replaying the stale draft request is rejected. The customer
can compare its business digest with the version 2 invoice.

See [Application backends](../../README.md#application-backends) for the SDKs
and [console integration](../../skills/evenrel-admin/SKILL.md) for management APIs.
