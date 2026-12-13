# EvenRel for JavaScript and TypeScript backends

This ESM package runs on Node 24 and Bun 1.3.14. It is available in this
checkout. No package version has been published. It requires a trusted
application backend, an installed application and a server key with
`auth.authz:check` in the intended Space.

From the repository root run the following commands.

```sh
cd sdk
bun install --frozen-lockfile
bun run build
```

Use a local package reference to `sdk/js` in your backend and import
`@plystra/auth-sdk`. The build generates request and response types from
[the server contract](../../openapi/server.json) and writes ESM and type
declarations to `dist/`. The package has no browser entry point. Do not
bundle the client or the application key in a browser application.

## Check a read

The application supplies its trusted configuration. Use an HTTPS issuer,
the application client ID, the server listener base URL without `/server/v1`,
and an API key from a secret store. HTTP is accepted for literal loopback
addresses `127.0.0.1` and `[::1]` during local testing. An explicit `jwksURL`
must come from trusted deployment settings. It defaults to
`/.well-known/jwks.json` under the issuer.

```ts
import { createEvenRel, type CheckRequest, type Config } from "@plystra/auth-sdk";

export function invoiceReader(config: Config) {
  const client = createEvenRel(config);
  return async (token: string, invoice: CheckRequest["resource"]) => {
    try {
      await client.verifyAccessToken(token);
      const result = await client.check({
        subject: { token }, action: "invoice:read", resource: invoice,
      });
      return result.decision === "allow";
    } catch {
      return false;
    }
  };
}
```

Pass the raw access JWT without its Bearer prefix. Derive `type`, `id`,
`space_id`, `group_id` and `owner_member_id` from the actual resource in
your system. Never copy authorization facts from a caller's proposed changes.
Trusted identity assertions require a key with explicit assertion permission.
A user-only assertion also requires a target Space.

`verifyAccessToken` enforces ES256, the `at+jwt` header, a single application
audience, issuer, token ID, subject, type, issue and expiry times, and `nbf`
when present. Its result includes `subject`, `type`, `expiresAt` in Unix seconds,
and `memberId` when present. An Agent's subject must match the member ID.
A user without a selected member has no member ID. Public signing keys are
cached for five minutes. Concurrent refreshes are shared, with a one-second
limit on additional unknown-key refreshes. The issuer receives no application key.

## Failure and retry behavior

Always check the current permission before acting, including after local
token verification. `batchCheck(requests)` accepts 1 to 100 items and returns
the decisions in input order. Both methods return `decision_id` and
`policy_version` for each decision. A denial includes `deny_code`.
The client caches no authorization decisions.

A failed request throws `EvenRelError`. Treat every error as failure to
authorize. Check `code` for `INVALID_REQUEST`, `INVALID_TOKEN`, `UNAVAILABLE`
or `HTTP_ERROR`. The latter includes `status`, including 401 after session
revocation and 503 during service unavailability. The client limits requests
to five seconds, rejects redirects, duplicate JSON names, malformed decisions
and incomplete batches, and never automatically retries. A server may have
consumed an approval before a connection broke. Reconcile uncertain results
through the application and audit logs before any new attempt.
Do not log credentials, token-bearing inputs or response bodies.

Run `make js-sdk-check` from the repository root with Go, Node, Bun and
Docker installed. The live test supplies temporary credentials through
standard input, checks the signed JWT, runs both decision endpoints, verifies
failure during an outage and after revocation, and correlates the denial with
the corresponding database audit event.
