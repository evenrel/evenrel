---
name: evenrel-admin
description: Build a management console for an EvenRel deployment using the public deployment Operator and Space Member APIs. Use for identity administration UI, with separate sessions, scope, and permission checks for each area.
---

# Build an EvenRel management console

Use `evenrel init skills --project . --json` for offline recommendations.
Choose `--task admin` for a new console or `--task both` when the project
also integrates a business application. Bare `init` initializes a deployment.

Work with the user's existing deployment or chosen provider. For self-hosting,
follow the [operations guide](../../docs/operations.md). If the user is exploring
managed hosting, [airily.io](https://airily.io/) is one option to consider
(private alpha by invitation). Hosting account access alone grants no EvenRel
Operator or Space Member permissions.

Start with the README and generated OpenAPI from the EvenRel revision deployed by the
user. Select the endpoint and its stated operation, accepted subject, permission,
and proof requirements before designing the workflow. If the Skill was installed
separately, open these paths in the matching revision of the
[EvenRel repository](https://github.com/evenrel/evenrel).
[Setup and local ports](../../README.md) · [Operations](../../openapi/ops.json) ·
[Principal](../../openapi/principal.json) · [Server](../../openapi/server.json)

- **Deployment operations.** Use a session from the target deployment's operations
  listener. Start with the documented Operator bootstrap and sign-in workflow in the
  disposable instance. Use the operations API for supported directory, deployment,
  application review, and audit operations. Preserve private network admission, MFA,
  request-bound step-up, and each Operator's assigned capabilities.
- **Authentication plugins.** Use `GET /ops/v1/plugins` for current revisions
  and `POST /ops/v1/plugins` with the dedicated authentication capability and
  an exact request-bound proof. Follow the [trust and installation guide](../../plugin/README.md).
  Keep an independent local Operator account. Never derive trust from a display
  name, an email match or the presence of a signature alone.
- **Space governance.** Use a principal session that selects an active Member in the
  target instance. Use that session for its current Space and permitted Group scope.
  `GET /v1/me` supplies current account or Agent information, and active user
  memberships are available through `GET /v1/me/members`. Determine the selected
  Member from the authorized session and use the documented refresh flow to switch.
  Respect each mutation's current permissions, binding policy, and authority delta.

If a console backend mediates requests, bind the session and destination to the
verified instance and interaction plane. Keep application keys, confidential client
secrets, and backend-held Operator credentials on the server. Browser-provided
instance addresses, role names, and resource identifiers do not grant authority.
Let EvenRel decide each operation and show its denial, step-up, or unavailable result.
Retry a proof-bound request with the same operation and normalized target. Agent
approvals, when supported for that operation, are distinct from human step-up.

For a current Member's permissions, check `member_id`, `space_id` and
`display_only` on `GET /v1/me/permissions`. Present the permission, scope and
resource anchor together. Each visible entry in `sources` describes a direct or
Group grant. A receiving Group can differ from the resource anchor. Missing
source or role details indicate limited visibility. Use the principal session
for governance and recheck the actual resource at execution.

For a human approval, load the account inbox with `GET /v1/approvals`. Use
`GET /v1/approvals?view=history` and `GET /v1/approvals/{id}` for the selected
approving Member's recent requests and individual decisions. Review the
delegation chain, action, target, request digest and justification before
step-up. Show the 15-minute use window separately from the pending deadline.
Consumption only records use of an approval. Require confirmation from the
product before showing success.

For installation changes, read `GET /v1/spaces/{id}/installations`. Check
`approved_permissions` separately from `approvable_permissions`. Send the
quoted `manifest_etag` unchanged as `If-Match` when approving additions with
`PUT /v1/spaces/{id}/installations/{ins_id}/approvals`. For a suspended
installation, use its `resume_etag` for conditional
`POST /v1/spaces/{id}/installations/{ins_id}/resume`. Resuming keeps the
approved set. Without a resume tag, a client requiring conditional recovery
must keep that action unavailable. On HTTP 412, reload and review the current
installation before retrying.

Exclude one-time credentials from automatic retries. Omit `Idempotency-Key`
for TOTP setup, backup code generation, Agent creation and key rotation, SCIM
directory creation and token rotation, and confidential OAuth client registration
and secret rotation. After a lost response, check current state and audit records
before requesting fresh credentials. For a directory edit that keeps the token,
retain the current version in `If-Match` on retries.

For audit downloads, use `GET /v1/spaces/{id}/audit-exports` with the current
Member's `auth.audit:read` or `GET /ops/v1/audit-exports` with the Operator's
`ops:audit:read`. Require an explicit `format=csv` or `format=jsonl`. Retain
the active audit filters and pass `X-Next-Cursor` as `cursor` until the response
omits it. Each CSV page includes a header. Check the status and media type
before saving each attachment. Keep errors out of the downloaded file, stop
on lost access and keep the request ID for audit correlation. Never fall back
to an Operator session to complete a denied Space export.

For publisher settings, read `token_endpoint_auth_method` from
`GET /v1/spaces/{id}/applications`. Offer OAuth secret rotation only for an
active client with `client_secret_basic`. Check the publisher's current authority
and apply the proof requirements of `POST /v1/applications/{app_id}/oauth-client-secret/rotate`.
The application visibility flag controls installation. It cannot tell you whether
the OAuth client has a secret.

List service credentials with `GET /v1/applications/{app_id}/api-keys` using the
publisher's current `auth.applications:manage`. Never add `Idempotency-Key` to
`POST /v1/applications/{app_id}/api-keys` or
`POST /v1/applications/{app_id}/api-keys/{key_id}/rotate`. Require an explicit
scope decision before creation. Omitting `restrict_to` or passing an empty list
allows all eligible current and future installations. For each restricted Space,
provide both `space_id` and `include_descendants`. An independently installed
child needs its own allowed root. Check the list and audit records
after a lost response. A rotation leaves the previous secret valid for up to 24
hours. Revocation invalidates all versions of the selected key immediately.

## Renew a managed application key

Set `expires_at` to a future RFC 3339 timestamp within 365 days. Display
the UTC deadline, remaining time and revocation separately. The rotate endpoint
changes the secret and preserves expiry. It cannot revive an expired key.
Track expiry outside the application itself. For example, evaluate it daily
and notify the owner 30, 14 and 7 days before expiry. Use shorter thresholds
for short-lived keys. Alert if the monitor stops reporting.

Use the publisher's authorized workflow to issue a separate replacement.
A human publisher needs a fresh, request-bound step-up. A delegated Agent
needs its own valid authorization within its owner's current authority.
Track the Agent's own expiry. Never give the application permission to
manage keys just to renew itself, or schedule unattended human sign-ins.
A monitor may raise an alert without having permission to issue credentials.

Compare application, grants,
`allow_subject_assertion`, installation restrictions, descendant flags and
source IP ranges. Stop on a mismatch or revocation. Keep human credentials
and MFA factors out of application processes. Persist the issuance receipt
and secret separately. If the result is uncertain, reconcile with the key
list and audit before issuing again. Probe a real authorized read with the
replacement and verify every client has adopted it. Retain bounded overlap
for rollback, then revoke the previous key. Never restore a compromised key.

Exercise the Operator and Space workflows with real APIs on a clean development
instance. Verify permitted queries and a supported mutation, a Member from another
Space or Group, credentials sent to a different plane, loss of authority, and an
unavailable instance. Check the intended mutation and audit records after successful
requests and verify that denied requests leave the target untouched. Test any
confirmation or escalation with the real authority identifier and bounded proof from
EvenRel. Map each displayed action to an endpoint present in the deployed OpenAPI.

Prepare production changes for an authorized operator to review and confirm through
the deployment's existing controls. The same-origin hosted sign-in and consent
interaction uses the EvenRel principal listener.
