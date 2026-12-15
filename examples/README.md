# Three small EvenRel examples

Each example runs a Node.js program against live HTTP handlers. Run the
integration commands from the repository root with Docker, the Go toolchain
from [go.mod](../go.mod), Node.js 24 and Bun 1.3.14. The tests create
temporary PostgreSQL databases and credentials. No external account or
existing EvenRel deployment is needed.

## Basic authentication

```sh
go test -tags jssdk ./internal/plane/principal -run '^TestJavaScriptSDKBasicAuthenticationExample$' -v -count=1
```

[The client](basic-authentication.mjs) starts password sign-in, answers the
TOTP challenge if required, reads the current User and signs out only its
own session. The test verifies that the session is revoked. This example
is for a trusted first-party client. For a third-party application, use
[hosted OpenID Connect](../docs/integration.md) to keep passwords out of the app.

## Multi-tenant SaaS

Build the [JavaScript SDK](https://github.com/evenrel/evenrel.js) once before running either
authorization example.

```sh
git submodule update --init -- sdk/js
(cd sdk/js && bun install --frozen-lockfile --ignore-scripts && bun run build)
go test -tags jssdk ./internal/plane/server -run '^TestJavaScriptSDKAuthorizationExamples$/^multi-tenant-saas$' -v -count=1
```

[The backend](multi-tenant-saas.mjs) verifies a User JWT and reads the
selected Member ID from it. The same read is checked against two Spaces.
The first is allowed. The second falls outside the application key's scope
and returns `KEY_SCOPE_EXCLUDED`. The decisions have separate audit IDs.
Use [Invoice SaaS](invoice-saas/README.md) for an application with a
dedicated business database.

## AI Agent authorization

```sh
go test -tags jssdk ./internal/plane/server -run '^TestJavaScriptSDKAuthorizationExamples$/^ai-agent-authorization$' -v -count=1
```

[The backend](ai-agent-authorization.mjs) verifies an Agent JWT before
checking `invoice:approve`. The test grants the permission to both the Agent
and its owner and requires human approval. `APPROVAL_REQUIRED` stops the
operation. A User JWT is also rejected. The example writes no invoice.
For a tool that creates an approval request, see the [MCP guide](https://github.com/evenrel/go-evenrel#protect-an-mcp-tool).

## Run a client against your test deployment

Use an isolated instance. Pass one JSON object on stdin from a trusted secret
manager. For example, run `node examples/basic-authentication.mjs` with
its input redirected from your secret manager. Interactive terminal input
is refused. Keep credentials out of command arguments, shell history and logs.

| Program | Input fields |
| --- | --- |
| `basic-authentication.mjs` | `origin` (principal origin without a trailing slash), `email`, `password`, optional `spaceId` and a fresh `mfaCode` if enrolled |
| `multi-tenant-saas.mjs` | `config`, a User access JWT in `token`, and `spaceIds` containing two distinct Space IDs |
| `ai-agent-authorization.mjs` | `config`, an Agent access JWT in `token`, `invoiceId` and the invoice's `spaceId` |

The SDK `config` object needs `issuer`, `serverURL`, `clientId` and an
application `apiKey` with `auth.authz:check`. Set `jwksURL` only when the
issuer's keys are served at a separate trusted URL. Resolve these values
and resource ownership on the server. Use HTTPS except for literal loopback
addresses during development.

Each script emits JSON on success. Exit code 0 means success or all checks
allowed, 2 means at least one check denied access, and 1 means no reliable
result. The tests expect denials and exit successfully when verified.
An authorization check can consume an existing approval even though the
example writes no invoice. After a timeout reconcile approvals and audit
events before attempting the operation again.
