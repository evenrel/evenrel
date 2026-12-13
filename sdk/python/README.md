# EvenRel for Python backends

Use the local `evenrel` package on a trusted application server. It supports
synchronous and asynchronous requests and verifies application access tokens
against the deployment's trusted public keys. No package has been published.

In `sdk/python`, run `uv sync --locked` to install the locked dependencies.
Run `uv build --wheel` to build the package for local use. In another Python
project, use a local package reference pointing to this directory. The
models in `src/evenrel/_generated.py` come from the [server OpenAPI](../../openapi/server.json).
Run `make gen` from the repository root to update them.

## Authorize an invoice read

Configure the HTTPS issuer, application client ID, server listener base URL
without `/server/v1` and the server-side application key. The names below
are local to your application. The application must be installed in the target
Space, and the installation and key must have `auth.authz:check` there.

```python
import os

from evenrel import AsyncClient, Client, EvenRelError

config = {
    "issuer": os.environ["EVENREL_ISSUER"],
    "client_id": os.environ["EVENREL_CLIENT_ID"],
    "server_url": os.environ["EVENREL_SERVER_URL"],
    "api_key": os.environ["EVENREL_API_KEY"],
}
client = Client(**config)
async_client = AsyncClient(**config)


def may_read(token: str, resource: dict[str, str]) -> bool:
    try:
        client.verify_access_token(token)
        decision = client.check({
            "action": "invoice:read", "subject": {"token": token}, "resource": resource,
        })
        return decision.decision == "allow"
    except EvenRelError:
        return False


async def may_read_all(token: str, resources: list[dict[str, str]]) -> bool:
    try:
        await async_client.verify_access_token(token)
        decisions = await async_client.batch_check([
            {"action": "invoice:read", "subject": {"token": token}, "resource": resource}
            for resource in resources
        ])
        return all(item.decision == "allow" for item in decisions)
    except EvenRelError:
        return False
```

Load the resource `type`, `id`, `space_id`, `group_id` and `owner_member_id`
from your authoritative business records. Pass a raw JWT without a Bearer
prefix. Member or user assertions require explicit key permission and an
authoritative source for the asserted subject. A user-only assertion requires
a resource Space. Never log request bodies, credentials or token strings.

The client accepts HTTPS and literal HTTP loopback addresses `127.0.0.1` and
`[::1]` for local development. Supply `jwks_url` only from trusted settings.
It defaults to `/.well-known/jwks.json` beneath the issuer. `verify_access_token`
checks ES256, `at+jwt`, issuer, a single audience, token ID, identity, issue,
expiry and optional not-before times. A user can have no selected member.
An Agent must identify its own member. The returned `Identity` exposes
`subject`, `type`, `member_id` and `expires_at` in Unix seconds.

Reuse clients for the five-minute signing key cache. An unknown key can
trigger a refresh with a one-second cooldown. Asynchronous verification
runs the synchronous PyJWT key lookup off the event loop. Authorization
decisions are always fetched online. `check` and `batch_check` return
`CheckDecision` objects with `decision_id`, `policy_version`, `decision` and
optional `deny_code`. Batches contain 1 to 100 items in input order.

## Failure handling

Permit execution only after an explicit allow. Treat `EvenRelError` as failure
to authorize. Its `code` is `INVALID_REQUEST`, `INVALID_TOKEN`, `UNAVAILABLE`
or `HTTP_ERROR`. HTTP failure includes `status`, such as 503 during an outage
or 401 for a revoked session. Requests have five-second HTTPX timeouts.
The clients reject redirects, duplicate JSON names, ambiguous decisions
and incomplete batches. There are no automatic retries. A lost response
can follow a committed approval consumption. Reconcile business and audit
state before considering a new attempt.

Run `make python-sdk-check` at the repository root with Docker, Go, uv and
Python installed. It runs strict Pyright, pytest and live authorization,
denial audit, outage and revocation checks against disposable PostgreSQL.
