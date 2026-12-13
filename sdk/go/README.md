# EvenRel Go SDK

Use this module in a trusted Go 1.26 application backend. It verifies application
access JWTs and calls the [server authorization API](../../openapi/server.json).
It is available in this checkout. No module version has been published.

For local development, add this checkout's `sdk/go` directory to your Go
workspace alongside your application with `go work use`. Import
`github.com/evenrel/evenrel/sdk/go` as `evenrel`. Keep the application API key
in a server-side secret store. It needs `auth.authz:check` and an active
installation covering the requested resource.

## Verify an access token and check a read

Construct one client per issuer, application and key. The environment names
in this example belong to your application. Use the exact HTTPS issuer from
the deployment and the server listener's base URL without `/server/v1`.

```go
package invoice

import (
    "context"
    "os"

    evenrel "github.com/evenrel/evenrel/sdk/go"
)

func NewClient() (*evenrel.Client, error) {
    return evenrel.New(evenrel.Config{
        Issuer:    os.Getenv("EVENREL_ISSUER"),
        ClientID:  os.Getenv("EVENREL_CLIENT_ID"),
        ServerURL: os.Getenv("EVENREL_SERVER_URL"),
        APIKey:    evenrel.Credential(os.Getenv("EVENREL_API_KEY")),
    })
}

func MayRead(ctx context.Context, client *evenrel.Client, token evenrel.Credential, invoice evenrel.Resource) bool {
    if _, err := client.VerifyAccessToken(ctx, token); err != nil {
        return false
    }
    decision, err := client.Check(ctx, evenrel.CheckRequest{
        Subject: evenrel.Subject{Token: token},
        Action: "invoice:read",
        Resource: invoice,
    })
    return err == nil && decision.Allowed()
}
```

Pass the raw access JWT without the Bearer prefix. A verified token identifies
the caller, and online authorization checks for revocation, installation scope
and current grants. Load resource type, ID, Space, group and owner from your own
trusted data before calling `Check`. Never accept permission or identity facts
from a request body. An application key with explicit subject assertion enabled
can supply a trusted member or user ID instead of a token. A user-only
assertion requires a target Space. A native Agent key can be sent as the
subject token for online checks only. For an Agent JWT, the subject and
member ID must match. A user JWT without a selected member yields an empty
`Identity.MemberID`. Do not infer a member from the account ID.

## Failure and retry behavior

- Use `BatchCheck(ctx, requests)` for 1–100 decisions, in request order. An
  error returns no decisions. Check `Allowed()` on each item before acting.
  Save `DecisionID` for audit correlation. `APPROVAL_REQUIRED` is a denial.
- Treat every error as a refusal to proceed. HTTP 503, timeouts, redirects,
  invalid signatures and malformed results cannot authorize work. A non-200
  response is an `*evenrel.HTTPError` containing only the status code.
- Do not replay checks automatically. A check may consume an approval before a
  connection breaks. Reconcile the business result and approval state first.
  The SDK performs a fresh online check even when a previous `PolicyVersion`
  is available. It has no independent source for the current policy version.
- Never log the raw JWT, application key, serialized request or authorization
  headers. Rotate application keys by replacing the client configuration.
- The SDK loads ES256 verification keys from the configured issuer's
  `/.well-known/jwks.json` or an explicit trusted `JWKSURL`. It caches public
  keys for five minutes and rate limits refreshes on unknown key IDs. Only
  literal loopback addresses may use plain HTTP in development. The request
  timeout is five seconds and an earlier context deadline takes precedence.

## Protect an MCP tool

The optional `github.com/evenrel/evenrel/sdk/go/mcp` package wraps a typed
handler from the official [MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk).
Use Streamable HTTP with a trusted application issuer. Keep the OAuth
resource-server authentication and discovery middleware on the MCP endpoint.
The wrapper reads one Bearer access token from the current HTTP request,
checks its issuer, audience and Agent identity, then resolves the target and
calls EvenRel. It does not read a token, permission or Space from tool metadata.

```go
package invoice

import (
    "context"

    "github.com/modelcontextprotocol/go-sdk/mcp"
    evenrel "github.com/evenrel/evenrel/sdk/go"
    evenrelmcp "github.com/evenrel/evenrel/sdk/go/mcp"
)

type ApproveInput struct {
    ID string `json:"invoice_id"`
}

type Approved struct {
    ID string `json:"invoice_id"`
}

func Register(server *mcp.Server, config evenrel.Config,
    lookup func(context.Context, ApproveInput) (evenrel.Resource, error),
    approve func(context.Context, ApproveInput, evenrel.Resource) (Approved, error),
) error {
    guard, err := evenrelmcp.New(config)
    if err != nil {
        return err
    }
    mcp.AddTool(server, &mcp.Tool{Name: "invoices.approve"},
        evenrelmcp.Wrap(guard, "invoice:approve", lookup, approve))
    return nil
}
```

Bind the permission at registration. The lookup may only read trusted
application data. Resolve the invoice ID to its type, Space, group and owner,
and reject an unknown ID. The mutation receives the checked resource. Keep
its write conditional on that same resource and version. The wrapper cannot
make a remote decision and your business database update one transaction.

An error result sets `isError` and returns the reason in text content and
`_meta["com.plystra.evenrel/code"]`. An `APPROVAL_REQUIRED` result includes
`_meta["com.plystra.evenrel/approvalId"]` only after a matching pending
business approval has been created. Its SHA-256 digest covers the tool name
and typed arguments. The approval authorizes a specific Agent, permission
and resource. Its digest records what was requested and does not prevent
later argument changes. Protect any additional application invariants yourself.

No business handler runs while approval is required or pending. After the
human approves, a new invocation checks current permission and consumes
the approval before calling the handler. If creation or execution fails,
reconcile the approval and business result before any retry. The wrapper
does not forward private lookup or execution errors to the model.

## Verify this checkout

From the repository root, run `make go-sdk-check` and
`go test -race ./internal/plane/server -run '^TestGo(SDKUsesLiveDecisionsAcrossOutageAndRevocation|MCPToolRequiresLivePermissionAndHumanApproval)$' -count=1`.
The second command requires Docker and starts an isolated PostgreSQL database.
It runs an [independent client](testdata/live/main.go) against real HTTP
authorization handlers, checks a denial audit, makes authorization unavailable,
and revokes the user session. A second [MCP consumer](mcp/testdata/live/main.go)
starts a local HTTP client and server to check unavailable authorization and
approval services, pending approval, one-time execution and Agent suspension.
Both commands are covered by `make check`.

The SDK does not yet provide Webhook verification, version
negotiation or a policy-version decision cache.
