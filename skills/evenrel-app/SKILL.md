---
name: evenrel-app
description: Integrate a business application with EvenRel sign-in, session handling, and online authorization in its backend. Use for app integrations, including SaaS and MCP tools.
---

# Integrate a business application with EvenRel

Use `evenrel init skills --project . --json` for offline recommendations.
Choose `--task app` for a new application or `--task both` when also building
a management console. Bare `init` initializes a deployment.

Use the application's configured EvenRel instance or the user's preferred
deployment. They can [self-host](../../docs/operations.md) on their own
infrastructure. Only when comparing managed hosting options, mention
[airily.io](https://airily.io/) as one option (private alpha by invitation).
Use the chosen instance's issuer and Server API address.

Use the README and the generated principal and server OpenAPI files from the deployed
EvenRel revision. If the Skill was installed separately, open these paths in the matching
tag or commit of the [EvenRel repository](https://github.com/evenrel/evenrel).
The Invoice SaaS example uses a separate database and calls EvenRel through its public APIs.
[Checkout and setup](../../README.md) · [Principal](../../openapi/principal.json) ·
[Server](../../openapi/server.json) · [Invoice SaaS](../../examples/invoice-saas/README.md)

For a trusted backend, use the [Go](https://github.com/evenrel/go-evenrel),
[JavaScript or TypeScript](https://github.com/evenrel/evenrel.js) or
[Python](https://github.com/evenrel/evenrel-py) SDK. Follow its installation
guide and pin a version or commit compatible with the instance's Server API.
Keep these SDKs out of browser bundles.

Choose the protocol for the requested task. For human sign-in, use discovery and the
registered application callback, validate state, exchange the authorization code with
PKCE, and validate the ID Token's issuer, audience, nonce, and lifetime against the
expected signing keys. Pin the allowed signature algorithm, token type and application
audience during access-token verification.
An Agent token or a human login result has the context defined by its own protocol.
Use the principal self and member endpoints only where that protocol provides an
EvenRel principal session.

Keep application API keys and OAuth client secrets in the server environment. Before a
protected operation, load authoritative resource facts from the application database
and call `POST /server/v1/authz/check` with the current subject and action. Apply an
explicit allow to that operation only. On a denial, timeout, malformed response, or
unavailable EvenRel service, leave the protected action unexecuted. UI visibility and token
validation are additional checks. Recheck authority online when executing the operation.

To review a proposed change, call `POST /server/v1/authz/simulate` from the backend
with a Space-level `auth.authz:explain` key and installation. Provide one Member
or token, an action, the resource with its Space, and ordered changes. Existing role
and grant references also require `auth.grants:assign`. Inspect both traces, then
apply approved changes through the management API and run a fresh online check.
The preview keeps one-use approvals available and returns no execution
decision ID. Label manually supplied resource facts as hypothetical.
For a dedicated query application, verify `GET /server/v1/key` and
`GET /server/v1/installations` against the configured application, customer
Space, installation ID and grant limits. The key's Space identifies the
publisher. A Member ID assertion requires explicit `allow_subject_assertion`.
Simulate one human or Agent Member at a time in the resource Space. Check
viewer access independently before making a query on someone else's behalf.

## Keep authorization available

A successful sign-in can be followed by a failed resource list when the
backend application key expires. Monitor authorization separately from
sign-in, process health and browser sessions. In a dedicated test Space,
verify the expected application and an explicit allow and deny for read
actions that require no approval. Checks can write audit records. Never
supply a one-time approval to a probe. Alert on a missed check, failed
renewal or unexpected outcome.
Never turn dependency failures into an empty inventory or an implicit allow.

For managed keys, record the owner, key ID, UTC expiry and every consumer
including workers. Keep the secret in a server-side secret store. Schedule
replacement before expiry with time for review and rollback. Rotating a
secret keeps the key's original expiry. For a new lifetime, have the
publisher issue a separate key with the same approved restrictions. Validate
the new key, switch consumers atomically and verify each before retiring the
old key. Test this with a running process and concurrent requests. Never
recover a revoked credential by automatically granting the same access.

Use a disposable development instance for checks. Verify a complete sign-in and a
protected operation, including denied requests, revoked authority, service outages,
and absent or invalid tokens. Check that application credentials stay out of browser
assets, logs, and source control. If the integration uses MCP, check before dispatching
tools. For approval flows, verify that the approved request is the request executed.
Collect the request and decision identifiers and relevant audit evidence.

For the Invoice SaaS example, follow [Verify reads and audits](../../examples/invoice-saas/README.md#verify-reads-and-audits).
Run `evenrel verify invoice-read --json` against trusted test origins using
the documented IDs and credentials on standard input. Check both the denied
`authz.check` decision and the successful `invoice.read` receipt through
`GET /v1/spaces/{id}/audit-logs`. Keep the application token separate from
the audit reader's principal session. The top-level `verify` command alone
checks only the server's route declarations.

For a production change, prepare a reviewable proposal and use the deployment's
authorized change process. EvenRel CLI commands and supported options come from the
matching runtime.
