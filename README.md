<h1 align="center">EvenRel</h1>

<p align="center"><strong>Sign people in. Give agents permission to act. Keep a record of every decision.</strong></p>

<p align="center">
  <a href="#run-locally">Quickstart</a> ·
  <a href="docs/integration.md">Integration</a> ·
  <a href="docs/workforce.md">SSO</a> ·
  <a href="docs/operations.md">Self-hosting</a>
</p>

EvenRel is a self-hosted identity and authorization service for people and AI agents.
Your application owns its data. EvenRel checks who can act on it, in which Space,
and whether someone needs to approve the action.

## An agent asks to approve an invoice

In the [Invoice SaaS example](examples/invoice-saas/README.md), a customer grants
an agent access to one project. The application checks each request against the
customer's current permissions.

- **Allowed.** The agent can read an invoice in its project. The response includes a decision ID.
- **Denied.** An invoice in another project stays private. The customer can inspect the denial in the audit log.
- **Approval required.** The invoice stays in draft until a person approves and the backend checks permission again.

## Run locally

From the repository root, use Docker Compose to start PostgreSQL, apply migrations
and run EvenRel on four loopback ports.

```sh
docker compose -f docker-compose.dev.yml up -d --build
```

Check readiness and fetch the public signing keys.

```sh
curl --fail http://127.0.0.1:8090/readyz
curl --fail http://127.0.0.1:8080/.well-known/jwks.json
```

[Create your first operator](docs/operations.md#create-the-first-operator) to manage the deployment.
Stop the stack with `docker compose -f docker-compose.dev.yml down`. The database volume persists.

## Integrate an app or build a management console

Run the [three short examples](examples/README.md) for password and MFA sign-in,
tenant isolation and Agent approval. Each starts independently with a disposable
PostgreSQL database and runs against the HTTP API.

| Interface | Port | Use it for |
| :--- | ---: | :--- |
| [Principal](openapi/principal.json) | `8080` | Sign-in, OpenID Connect, sessions and Spaces |
| [Server](openapi/server.json) | `8081` | Token introspection and permission checks |
| [Operations](openapi/ops.json) | `8082` | Deployment administration |
| [Health](docs/operations.md) | `8090` | Health, readiness and metrics |

**Application backends** · [Go](https://github.com/evenrel/go-evenrel) · [JavaScript and TypeScript](https://github.com/evenrel/evenrel.js) · [Python](https://github.com/evenrel/evenrel-py)

Keep application keys on the server. Verify the token, then ask EvenRel for a
fresh decision before acting. Only an explicit allow authorizes the action.

- [Integrate an application](skills/evenrel-app/SKILL.md) or [build a management console](skills/evenrel-admin/SKILL.md).
- [Add a sign-in provider](plugin/README.md) or [build a plugin](skills/evenrel-plugin/SKILL.md).
- [Connect an identity provider](docs/workforce.md) with OIDC or SAML and provision users with SCIM.
- [Configure a deployment](.env.example) and review [upgrades and recovery](docs/operations.md) before going live.

## Verify a checkout

For the SDK examples and integration tests, run `git submodule update --init -- sdk/go sdk/js sdk/python`
from the repository root. This selects the SDK revisions tested with this server.
Running EvenRel itself requires no SDK checkout.

Run `evenrel verify --json` to [check route declarations offline](docs/integration.md#verify-a-checkout).
For a live check, [verify invoice reads and audit events](examples/invoice-saas/README.md#verify-reads-and-audits).

---

EvenRel is a Plystra Work. [Security policy](SECURITY.md) · [Apache 2.0](LICENSE) · [Font license](web/hosted/public/assets/noto-sans-OFL.txt)
