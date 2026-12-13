# EvenRel

EvenRel is a Plystra Work for identity, authorization, and Workflow. This repository
provides the self-hostable identity and authorization runtime for applications that
serve people and AI agents. It handles sign-in, membership in Spaces, resource-scoped
grants, delegation, approval, and audit. Applications use the server API to check
authority before acting on their own resources. Enterprise connections support
workforce sign-in and directory provisioning.

## Integrate an app or build a management console

| Task | Entry point |
| --- | --- |
| Integrate a business application | Use the application integration Skill for sign-in, session handling and online authorization from the application backend. [Application integration Skill](skills/evenrel-app/SKILL.md) |
| Build a self-hosted EvenRel management console | Use the management console Skill to connect deployment operations and Space governance to their respective APIs. [Management console Skill](skills/evenrel-admin/SKILL.md) |

Run `evenrel init skills --project . --json` in the project you are
integrating. The offline command recommends the guides above. It checks for
Go, JavaScript, Python and Rust manifests and inspects paths in `openapi.json`
and `openapi/{ops,server,principal}.json`. Each JSON contract is limited to
2 MiB. Operations and Space administration paths suggest the console guide.
Server and sign-in paths suggest the application guide. A recognized project
without these paths defaults to the application guide. For a new project or
a different intended task, specify `--task app`, `--task admin` or `--task both`.
These explicit modes skip file detection. The command never installs files,
contacts a server or initializes a database. Bare `init` initializes a deployment.

The EvenRel runtime provides public HTTP APIs, a CLI, and hosted sign-in and consent on the
principal listener. Use the management console Skill to build an administration UI for an
EvenRel deployment. Deployment operations use an Operator session. Space governance uses
a Member session from the same deployment.

An approved confidential application can supply an optional `space_name` with
the verified user's `access_token` when posting the workspace bootstrap form
to `/oauth/workspaces/bootstrap`. A request with `space_name` returns the
stored Space name. Replaying the same workspace receipt preserves that name.

A signed-in User can list new-Member invitations for their verified email with
`GET /v1/me/invitations`, then accept one with `POST /v1/invitations/accept`
and an `invitation_id`. Discovery returns Space names and expiry times. Acceptance
creates and binds a human Member. Space authority is granted separately.

For apps that ask Users to accept the invitation after sign-in, submit
`email`, `password`, and the new-Member `invitation_token` to
`POST /v1/auth/sign-up/invitation`. The token must match the email and an active
Space. The endpoint uses the registration password policy and requires configured
email verification. After verification, the signed-in User can still list and
accept the pending invitation. The `open` and `invite_only` registration modes
support this endpoint.

The hosted EvenRel wordmark bundles Noto Sans under the SIL Open Font License.
The principal listener serves the notice at `/oidc/assets/noto-sans-OFL.txt`. [Font notice](web/hosted/public/assets/noto-sans-OFL.txt)

## Run locally

With Docker Compose, run this command from the repository root.

```sh
docker compose -f docker-compose.dev.yml up -d --build
```

The development stack starts PostgreSQL 17, applies migrations and starts EvenRel. It publishes
four ports on the IPv4 loopback interface and keeps the database in a named volume.
Once the service is ready, these requests return its readiness status and public signing keys.

```sh
curl --fail http://127.0.0.1:8090/readyz
curl --fail http://127.0.0.1:8080/.well-known/jwks.json
```

| Port | Purpose | API reference |
| --- | --- | --- |
| 8080 | Account and Agent access, OAuth, SSO and discovery | [Principal API](openapi/principal.json) |
| 8081 | Application backend checks, introspection and audit | [Server API](openapi/server.json) |
| 8082 | Operator authentication and deployment policy | [Operations API](openapi/ops.json) |
| 8090 | Health, readiness and metrics | `/healthz`, `/readyz`, `/metrics` |

Use `POST /server/v1/authz/simulate` to preview a policy change for one
Member, action and resource in the same Space. Supply the subject, action,
resource including `space_id`, and 1–32 ordered `changes` from the
[Server API](openapi/server.json). Both the application key and installation
need Space-level `auth.authz:explain`. Referencing an existing role or grant
also requires `auth.grants:assign`. The preview runs in a read-only snapshot
and leaves approvals available. Only a fresh `authz.check` can authorize execution.

Set `EVENREL_HEALTH_ADDR=127.0.0.1:8090` on a production host to keep
health and metrics on loopback. The default `:8090` supports container and
development networks that enforce their own listener exposure.

### Upgrade an existing installation to EvenRel

Use the `evenrel` executable and the `EVENREL_` settings listed in
[`.env.example`](.env.example). Replace the previous product prefix on **all**
service, worker and migration settings, including the environment selector.
Preserve the issuer, key material, application identifiers and database contents.
Set `EVENREL_ENVIRONMENT=production` explicitly for production. The service
does not read retired variable names.

For data created under a different binary name, set
`EVENREL_PREVIOUS_STORAGE_NAMESPACE` to that original binary name in lowercase,
without a directory or file extension. Keep the same value on every replica
and worker. This retains the authenticated encryption contexts for stored
signing keys, SSO credentials, pending responses and queued email, along with
rate-limit counters. Leave it empty for new installations. Changing it later
requires migrating that encrypted data first.

Provision `evenrel_owner` and `evenrel_app` before fresh migrations. Existing
databases keep their grants by PostgreSQL role identity. Have the database
administrator plan the role transition and update both connection strings
before switching traffic. Do not replay applied migrations or recreate an
existing database. Rehearse the transition on a restored copy and check
readiness, token verification and mail delivery. A role change requires a
separate transition before a mixed-version rollout.

Publish the verification TXT record under `_evenrel` for new domain checks.
People with a sign-in flow in progress may need to restart it after the
interaction cookie changes. Use the new metric names in alert rules.

### Rolling updates

Keep the public issuer and client URLs stable. For one instance, run the
candidate on a separate set of private ports with the same PostgreSQL database,
issuer, signing seed, signing-key encryption key, session HMAC key ring, data
key and authentication policy. Each customer instance needs its own database
and credentials. An ephemeral development signing key cannot preserve sessions
across replicas.

1. Check that the two binaries support the same applied migration version,
   stored data, background job payloads and client contracts. The readiness
   check requires the exact migration version embedded in each binary.
   Do not run a migration during this handoff. A schema change needs its own
   tested multi-release transition before the old binary can be retired.
2. Start the candidate while the existing replica stays in service. Startup
   binds all four listeners before serving any HTTP requests. Wait for
   `/readyz` to return 200, check the public issuer and signing keys, and
   exercise an existing session and authorization on the candidate. Keep the
   health listener private. A failed probe leaves the old routing in place.
3. Switch all three API planes together at the ingress, keeping the old
   replica available for rollback. Check login, token refresh, authorization
   and denied access through the stable URLs. Restore the previous upstreams
   on failure. Avoid replaying writes with an unknown result.
4. Once the candidate is healthy under traffic, send SIGTERM to the previous
   replica. `/readyz` returns 503 during `EVENREL_DRAIN_DELAY` while
   `/healthz` and the API planes continue to serve traffic. Set the delay on
   each replica before launch to cover the load balancer's removal interval.
   The default `0s` starts shutdown immediately for deployments which already
   drain traffic at the ingress. The process then closes listeners, waits
   for in-flight requests and stops River. A drain timeout exits with failure.

Allow the supervisor more than the drain delay plus twice
`EVENREL_SHUTDOWN_TIMEOUT` (default `10s` for HTTP and another `10s`
for background jobs), with room for connection and telemetry cleanup.
Use a shutdown timeout longer than the slowest expected request.

Run `go test -race -count=1 ./cmd/evenrel -run '^TestReplicaDrainThroughPublicProcess$'`
with Docker to verify SIGTERM and a refresh crossing shutdown on a disposable
database. Set `EVENREL_TEST_ROLLING_PREVIOUS_BINARY` to an absolute path to a
trusted, statically linked Linux binary for the same architecture and schema
to test sessions in both directions. The previous binary issues the original
tokens and validates the refreshed session on rollback. Without that setting,
all three processes use the current source. Check ingress switching separately.

### Separate production database credentials

Run `evenrel migrate` in a migration job with the owner-role connection in
`EVENREL_MIGRATION_DATABASE_URL`. Keep the owner URL in the migration job's
secrets. Start `evenrel serve` with the runtime URL in `EVENREL_DATABASE_URL`.
EvenRel supports both a direct `evenrel_app` login and a dedicated login with
`role=evenrel_app` in that URL.

On a shared cluster, provision a separate database and login per instance. Revoke
`PUBLIC` access to each database, give its dedicated login `CONNECT`, and leave
the shared application role without `CONNECT`. Grant the dedicated login
membership in `evenrel_app` with `SET TRUE`, `INHERIT FALSE` and `ADMIN FALSE`.
The dedicated login and shared application role must hold no other role
memberships and cannot own a database.
EvenRel verifies the actual login, effective role and role privileges on every
new runtime pool connection when only the runtime URL is configured. EvenRel
continues to validate distinct roles when both URLs are configured, as in the
local Compose workflow.

### Create the first operator

Public registration starts closed. In a private terminal on the deployment host, initialize
the default Space and application once. Store the application key printed by `init`. Then
create the first operator. The following shell example reads a password from a private
file containing one line. Set `OPERATOR_PASSWORD_FILE` to that path and substitute the
intended operator's address.

```sh
docker compose -f docker-compose.dev.yml exec -T auth evenrel init
docker compose -f docker-compose.dev.yml exec -T auth evenrel operator bootstrap \
  --email owner@example.test --password-stdin < "$OPERATOR_PASSWORD_FILE"
```

The bootstrap command displays the operator's TOTP enrollment secret and its bootstrap API
key once. Enroll the factor, store the key securely and sign in using the password and
current TOTP code at `POST /ops/v1/auth/sign-in` on port 8082. A second bootstrap is refused.
Use the operations API to manage further operators, allowed origins, registration and session
policy. The Compose credentials and process-local signing key are for local development.

Stop the stack with `docker compose -f docker-compose.dev.yml down`. The database volume
persists. For an application example with its own database and online authorization checks,
see the [Invoice SaaS backend](examples/invoice-saas/README.md).

### Recover a locked-out deployment operator

When all operators have lost access, verify the operator's identity and account ID
against the deployment records. On the trusted deployment host, use the service's
application database role and its existing encryption keys. Run in a private terminal
with an owner-only temporary directory, preferably on memory-backed storage.

```sh
evenrel operator recover --user-id "$OPERATOR_USER_ID"
```

The command connects directly to PostgreSQL. It restores all capabilities of that
existing operator, including a disabled operator, and revokes that operator's sessions
and pending step-up proofs. It replaces every TOTP factor for the account and
clears pending TOTP setup. The password, passkeys, backup codes, other operators and
application keys are unchanged. Resolve a suspended or disabled account or a required
password reset separately. Bootstrap remains closed even when all operators are disabled.

The command reports the path of a private file in the host temporary directory
(`0600` on Unix). Use a protected channel to register the new Base32 secret in the
intended operator's authenticator. Remove the file immediately after enrollment.
Keep it out of terminal output, logs and backups. Sign in with the existing password and
a fresh code. Check `GET /ops/v1/audit-logs?action=ops.operator.recover` for a successful
`deployment_host` event with the correct target. Both lost sessions and old TOTP codes
must fail on every replica.

An in-flight session or identity lock can return `CONFLICT`. Let the request finish
before retrying. A failed audit insert rolls back the changes. After an uncertain
database outcome, reconcile the audit record before retrying. If recovery committed
but enrollment was lost or could not be saved, resolve the file error and repeat
recovery for the same operator. Every successful run replaces the previous secret.
No schema migration or HTTP recovery route is required.

### Download audit records

Use a principal access token with `auth.audit:read` for
`GET /v1/spaces/{id}/audit-exports?format=jsonl`. A group reader receives only
events from authorized groups. To export global events, use an operations session
with `ops:audit:read` on `GET /ops/v1/audit-exports?format=csv`.

Both endpoints accept `format=jsonl` or `format=csv` and the filters of the
corresponding `audit-logs` endpoint. Keep those filters and pass the response's
`X-Next-Cursor` as `cursor` until the header is absent. Each request returns up
to 50 events by default, with a maximum `limit` of 100. Each CSV page starts
with a header. JSONL has one event per line. CSV cells that could start a
spreadsheet formula receive a leading apostrophe. Downloads retain a limited
set of metadata and redact recognized credential and email patterns.

Store files privately. Discard a failed page and check the HTTP status before
appending data. The service checks access again and commits the page's
`audit.export` or `ops.audit.export` event before releasing the attachment.
The export endpoints require no additional configuration or migration.

### Set up workforce sign-in

1. A Space administrator creates an OIDC or SAML connection at
   `POST /v1/spaces/{id}/sso-connections` with request-bound step-up.
   For SAML, register the active connection with the IdP using the
   [service provider metadata](#register-a-saml-service-provider).
2. The administrator creates a directory at `POST /v1/spaces/{id}/directories`, selects
   `sso_connection_id` and the IdP's stable `sso_identity_claim`, and stores the SCIM
   token returned once. Provision the employee through `/scim/v2/{dir_id}/Users`.
   The employee's `externalId` must exactly match the selected IdP claim.
3. Start the employee's login at `GET /v1/sso/{connection_id}/start` and submit the IdP
   response to the matching callback. The account can renew its session at `/v1/auth/refresh`.
   For the built-in application sign-in page, register the enterprise OIDC callback at
   `/oidc/upstream` on the exact HTTPS EvenRel issuer origin. When an employee enters an email from
   a verified domain that requires this connection, EvenRel sends the browser to the IdP and then
   resumes consent for the original application. Use the same browser tab throughout the prompt.
   The registered connection and the verified upstream credentials determine the signed-in account.
4. On departure, use SCIM to set `active=false` with the current resource `If-Match` value.
   Related sessions and refresh credentials lose online access on commit, including sessions
   established through that binding before switching members. Reprovisioned employees sign in again.
   Reactivation checks the current directory configurator's authority over the returning user's
   member permissions and assignment rights. If coverage has been revoked, restore it or rotate
   the directory token as an authorized configurator, then retry with the current SCIM version.
   Rights anchored to a deleted group cannot be used and do not block reactivation; their records
   are retained. A single-binding member already held by another user must be resolved first.
   If an administrator has already restored the same user's active binding, reactivation keeps
   that binding and its expiration; the member and user must still be active.

SCIM User PATCH requests that leave all supported fields unchanged keep the same resource version
and modification time. They still require a valid directory token and current `If-Match` value.
An explicit repeated `active=false` also revokes a binding restored while the directory user was
inactive, without advancing an otherwise unchanged SCIM resource version.
SCIM `title` is directory profile data. Migration `0090` leaves existing users' titles unset. Provisioners
can set it on create, replace or PATCH, project it from User responses, and clear it with a PATCH
remove or by omitting it from a full replacement.

SCIM `phoneNumbers` are directory profile data and do not establish a verified sign-in or recovery
factor. Migration `0089` adds an initially empty phone profile to existing directory users.
Users can also be searched by `emails.value` within the same directory; this matches profile
addresses without changing login addresses. Both Users and Groups support case-insensitive
`displayName` filtering through collection GET and `.search`. Use `eq` for an exact name,
`co` for any position, `sw` for a prefix, and `ew` for a suffix.
Directory clients can search Users and Groups by exact SCIM resource `id` through the collection
GET or `POST .../.search`. Search uses the current directory token and returns current results even
when the same `Idempotency-Key` is sent again. Supported filter attributes may also be qualified
with the corresponding User or Group core schema URI.
For a directory User's SCIM ID, `Groups` also supports `members.value eq "<id>"` to find direct
directory-managed group relationships, including relationships retained for an inactive user.
Conversely, `Users` supports `groups.value eq "<group id>"` for the directory's direct members.
Use `pr` to find populated attributes before paging or selecting response fields. For example,
`name.givenName pr and title pr and active eq true` finds active Users with both profile fields.
`members pr` finds Groups with at least one direct directory User, even with `attributes=id`.
An inactive User still matches `active pr`. A removed profile field or an empty membership does
not match. Collection GET and `.search` support the same filters. Upgrade every serving node
before enabling these queries in a connector. No migration or re-provisioning is required.
Group resources support `attributes` and `excludedAttributes` on reads and write responses. Reads
that omit the entire `members` attribute do not load the group membership list.
Each Group member includes a directory-local User `$ref`; writes may echo the returned path, use a
reference relative to the directory root such as `Users/<id>`, or use the same path under the
configured issuer. The reference must match `value` and is never fetched.
SCIM GET and `.search` requests use a ten-second context for directory reads and fail with a SCIM
`503` when storage is unavailable; clients may retry after the service recovers.

Send a single UTF-8 JSON object with unique field names in every nested object, including
the members in a Group update. EvenRel rejects repeated names even when their casing or
JSON escaping differs. Check directory templates before upgrading all nodes. No migration
is required for this validation.

For failed writes, inspect the SCIM error `status` and optional `scimType`. Fix the document
structure (`invalidSyntax`), path (`invalidPath`), filter (`invalidFilter`) or data (`invalidValue`)
before retrying. Check the current resource for `noTarget` or `mutability`. A `409 uniqueness`
means an identifier is already in use or reserved. Reconcile against the directory's existing
record and never assign the identity to another user. Other conflicts can also return `409`
without a type. For `412`, read the latest resource and regenerate the change against its ETag.

Migration `0068` revokes existing enterprise SSO sessions whose original binding was unrecorded.
Deploy updated EvenRel binaries with the migration and plan for those users to sign in again.

Register the upstream OIDC client with `client_secret_basic`, or set the connection's
`token_endpoint_auth_method` to `client_secret_post` if the client was registered for
POST authentication. EvenRel checks the selected method against discovery before requesting
an authorization code or exchanging it. Migration `0085` defaults existing connections
to Basic. Re-create an existing connection configured to authenticate with POST.

### Register a SAML service provider

After creating the active SAML connection from the IdP's metadata, complete request-bound
step-up for `sso_connections.get` with the Space and connection IDs. Then read
`GET /v1/spaces/{id}/sso-connections/{conn_id}` with the same administrator session.
Save the decoded `data.saml_sp_metadata` string as an XML file and import it in the
IdP's SAML application settings. The XML carries the SP entity ID and the exact
HTTP-POST assertion consumer URL.

Configure the IdP to sign the SAML Response and Assertion, using SHA-256 or stronger.
Allow unsigned AuthnRequests as declared in the XML. In Keycloak, review **Client signature
required** after import and set it off if the import defaulted it on. Enable **Force POST
binding**, **Sign documents** and **Sign assertions**. When using SCIM, configure the stable
attribute selected on the directory and use a stable NameID. Verify a fresh sign-in as a
provisioned user before enforcing SSO for the Space.

### Monitor SAML certificate coverage

Schedule the read-only check on a trusted deployment host. Provide the database
connection through `EVENREL_DATABASE_URL` in the monitor's secret environment.

```sh
evenrel sso check-saml-certificates --within 720h
```

An exit status of `2` means the JSON report identifies at least one connection that
requires attention. Alert on the Space, connection, and reported status. An exit
status of `1` means the check failed. Route it to the deployment operator and alert
if the scheduled check stops reporting. A healthy run exits `0`.

For `coverage_ending`, import the replacement metadata before `coverage_until`.
Confirm a fresh sign-in with the new IdP signer before removing the old certificate.
`no_current_signer` and `invalid_trust` require immediate investigation. The report
calculates continuous coverage from the certificates configured in EvenRel. Confirm
which certificate the IdP actually uses during the rotation.

For Prometheus, enable the Node Exporter textfile collector on a private monitoring
host. Run the script below every five minutes from a scheduler that provides
`EVENREL_DATABASE_URL` and puts `evenrel` on its PATH. Give the scheduler
write access to the collector directory and give the exporter read access.
Use a monitoring database login with `CONNECT`, schema `USAGE` and `SELECT` on
the `id`, `space_id`, `provider`, `status` and `saml_idp_certificate` columns of
`sso_connections`.

```sh
sh docker/saml-monitoring/publish-textfile.sh /var/lib/node_exporter/textfile_collector 720h
```

Set `--collector.textfile.directory` on Node Exporter to that directory. Scrape it
with the Prometheus job name `evenrel-saml-trust` and load
[`docker/saml-monitoring/rules.yml`](docker/saml-monitoring/rules.yml) through
`rule_files`. Route the warning and critical alerts to the operating team's
Alertmanager receiver, with resolved notifications enabled.

The script publishes a complete snapshot atomically when the scan succeeds,
including when it finds trust issues. A failed scan preserves the last snapshot.
The rules raise a separate critical alert if the exporter is unavailable or the
snapshot is missing or more than 15 minutes old. Payloads contain only counts,
issue categories, and the monitoring target. Use the JSON check to locate a
connection, rotate through the normal SAML metadata flow, and wait for a fresh
scan to confirm that the alert cleared. [Node Exporter textfile collector](https://github.com/prometheus/node_exporter#textfile-collector) · [Prometheus alerting rules](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/)

With Docker running, the [SAML monitoring test](cmd/evenrel/saml_monitoring_process_integration_test.go) starts disposable
PostgreSQL, EvenRel, Keycloak, Node Exporter, Prometheus, and Alertmanager. It checks
that the coverage warning reaches a local webhook, then imports Keycloak's
updated metadata through the EvenRel API and verifies that the webhook receives the
matching resolved alert. Run the same steps with your deployment's receiver to
verify delivery to the on-call channel.

```sh
go test -race -tags=interop,monitoring -count=1 -timeout=8m \
  -run '^TestKeycloakSAMLMonitoringResolvesAfterPublicMetadataUpdate$' ./cmd/evenrel
```

### Provision signing keys

For a new persistent deployment, supply `EVENREL_SIGNING_KEY_ENCRYPTION_KEY`
from the secret store and create the encrypted signing seed in a private
directory. Point `EVENREL_SIGNING_KEY_FILE` at that file.

```bash
(
  umask 077
  set -C
  evenrel signing-key generate > "$EVENREL_SIGNING_KEY_FILE"
)
```

`signing-key generate` writes an encrypted PEM labeled `EVENREL ENCRYPTED SIGNING KEY`.
EvenRel can also load encrypted signing seeds generated by earlier releases.

Run `evenrel migrate` before serving. In deployments that configure an encrypted
ES256 PEM, use the same initial file, issuer and signing-key encryption key on every replica.
The first successful startup initializes the shared PostgreSQL signing key set. Later starts
load that set using the configured issuer and encryption key. Running replicas read the
database ring for issuance, verification, JWKS and readiness. After a rotation commits,
new tokens use the active key and JWKS publishes the active and retiring public keys.
An unreadable ring makes the service unready. Requests that need its keys return HTTP
503 until access is restored. Failed issuance rolls back the consumption of an OAuth
authorization code or a session refresh token, allowing the caller to retry.
The mounted file supplies the initial key when the database has no signing keys.
Development without a configured file continues to use an ephemeral process-local key.

Keep the signing-key encryption key outside PostgreSQL and available to restore its backups.

### Measure authorization HTTP latency

Run on an idle development host with Docker. The test provisions its own
PostgreSQL and EvenRel processes, account, private application and scoped application
key through the test harness and public CLI and APIs. It also creates an Agent
with a read-only grant and uses its Agent key as the subject. Pin the database
image when comparing runs.

```sh
EVENREL_TEST_POSTGRES_IMAGE=postgres:17.10-alpine go test -tags performance ./cmd/evenrel \
  -run '^TestAuthzHTTPPerformanceThroughPublicProcess$' -v -count=1 -timeout=8m
```

The baseline checks a single action and a batch of 100 distinct resources. Each
case makes five warmup requests and measures 60 full HTTP responses from one
client, then logs nearest-rank p50, p95 and maximum latency. Loaded cases run
authenticated settings reads on the operations listener at up to four requests
per second and report their completed count. Keep the database version and
host resources consistent for comparisons. These measurements use the current
token-subject business path, which bypasses the subject decision cache.

### Back up EvenRel and rehearse workforce recovery

Use a PostgreSQL client that supports the source server version. Configure two libpq services
with TLS verification and credentials from your secret store. Set `EVENREL_BACKUP_SOURCE` to
the service that can read the source database. Set `EVENREL_RESTORE_TARGET` to a privileged
restore service for a newly created, isolated database. Provision the required database roles
with their original names on the target before restoring. The database archive preserves
object ownership and grants, while PostgreSQL roles themselves are managed separately.

The example uses [age](https://github.com/FiloSottile/age) to encrypt the archive as it is
written. Set `EVENREL_BACKUP_RECIPIENT` to an approved public recipient, `EVENREL_BACKUP_FILE`
to a new archive path, and `EVENREL_BACKUP_IDENTITY` to the recovery identity file supplied
through the secret store. Keep that identity separately from the backup.

```bash
set -euo pipefail
umask 077
test ! -e "$EVENREL_BACKUP_FILE"
partial=$(mktemp "${EVENREL_BACKUP_FILE}.partial.XXXXXXXX")
trap 'rm -f -- "$partial"' EXIT
pg_dump --dbname="service=$EVENREL_BACKUP_SOURCE" --format=custom \
  | age --encrypt --recipient "$EVENREL_BACKUP_RECIPIENT" > "$partial"
ln -- "$partial" "$EVENREL_BACKUP_FILE"
```

Keep the matching EvenRel build, issuer configuration and IdP trust configuration available
for recovery. Retain the original `EVENREL_DATA_KEY`, `EVENREL_SESSION_HMAC_KEYS`
and `EVENREL_SIGNING_KEY_ENCRYPTION_KEY` securely. The database holds the encrypted
persistent signing keys. Preserve `EVENREL_SIGNING_KEY_FILE` if your deployment uses
a mounted bootstrap key file.

Restore into the isolated, empty database while EvenRel and its workers are offline. Restore
the whole archive in one transaction and discard the target if any part of the pipeline
fails. Run EvenRel at the backed-up version first and use the restricted application role for
the service. Keep the recovery environment private and suppress external job delivery
during rehearsals.

```bash
set -euo pipefail
age --decrypt --identity "$EVENREL_BACKUP_IDENTITY" "$EVENREL_BACKUP_FILE" \
  | pg_restore --single-transaction --dbname="service=$EVENREL_RESTORE_TARGET"
```

Check readiness, public signing keys, the directory record and its version, and sign-in
against the configured IdP. A rehearsal that captures a known SCIM suspension should verify
that pre-suspension access and refresh tokens still fail and a separate active account or
session remains usable. Re-enable the rehearsal employee through SCIM and require a fresh
SSO ceremony. Verify that the resulting identity is the original user and member.

Before exposing a recovered database, reconcile changes made after the snapshot against
authoritative directories and other identity and credential-management records. An older
snapshot may predate employee departures, removed memberships or credential revocations.
Keep the deployment isolated until those changes have been reapplied and checked. Record
the backup timestamp tested, recovery time, result and any gap against your recovery
objectives. See [pg_dump](https://www.postgresql.org/docs/17/app-pgdump.html) and
[pg_restore](https://www.postgresql.org/docs/17/app-pgrestore.html).

#### Replay offboarding missing from an older snapshot

Keep the restored service private. From the authoritative directory, obtain each confirmed
departure's stable `externalId` and its directory assignment. Use the corresponding restored
directory's current SCIM bearer credential through your secret store. Work on the isolated
recovery URL and retain a record of the authoritative changes you reconcile.

1. Send `POST /scim/v2/{directory_id}/Users/.search` with `Content-Type: application/scim+json`.
   The [restore tests](internal/protocol/directory_saml_restore_integration_test.go)
   show how `findSCIMRecoveryUser` builds the search request. JSON-encode the
   external ID before appending it to `externalId eq `, then encode the complete
   request body. Ask for `id`, `externalId`, `active` and `meta` with `count` set
   to 2 so a second match is visible. Proceed only when `totalResults` and the
   length of `Resources` both equal 1, the external ID matches exactly, and the
   result includes both an ID and a version.

2. If the restored user is active, send `PATCH /scim/v2/{directory_id}/Users/{id}` using
   the returned `id` and `meta.version` as the strong `If-Match` value. The restored version
   comes from the recovery database. On HTTP 412, read the record again and reconcile the
   concurrent change before issuing another write. Skip records that are already inactive.

   ```json
   {
     "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
     "Operations": [{"op": "replace", "path": "active", "value": false}]
   }
   ```

3. Read back the inactive record. Verify that pre-departure access and refresh tokens fail,
   including an enterprise session that switched member before departure, and check that an
   independent session retains access. Complete reconciliation of all changes after the backup
   timestamp before opening recovered traffic.

#### Reconcile SCIM directory credentials rotated after the backup

A backup taken before a directory token rotation contains the original credential digest.
In an isolated restore, that credential can authenticate again. Identify affected directories
from the source rotation audit and provisioning records. Keep synchronization paused while
an authorized administrator reconciles each directory on the recovered service.

1. Complete TOTP step-up for `directories.list` with the operation and `space_id` in the
   request. Read `GET /v1/spaces/{space_id}/directories` and match the directory ID. Use the
   recovered row's `version` to construct the management validator, for example `W/"1"`.
2. Complete a fresh step-up for `directories.update` in the recovered administrator session.
   Its request contains `operation`, `space_id`, `directory_id`, the numeric `version`,
   `name: ""`, `rotate_token: true`, `sso_connection_id: null` and `sso_identity_claim: null`.
   Send `PATCH /v1/spaces/{space_id}/directories/{directory_id}` with that `If-Match` and
   `{"rotate_token":true}`. On HTTP 412, read the current recovered version and reauthorize.
   Store the one-time token in the provisioning connector's secret store.
3. Read a known SCIM user using the new credential. In a rehearsal with dedicated credentials,
   confirm both earlier tokens receive HTTP 401 on the recovered service. Check its Space
   audit log for a successful `directory.token.rotate` event with the directory and request
   IDs. Resume provisioning against the recovered service after reconciliation.

Run the local rehearsal with Docker and
`go test -race ./cmd/evenrel -run '^TestSCIMDirectoryCredentialRotationAfterRestore$' -count=1`.
It takes a PostgreSQL logical backup before rotating the source token, restores into another
PostgreSQL instance and verifies independent credentials, SCIM data and rotation audits
through the running EvenRel services.

#### Reconcile application keys revoked after the backup

Keep restored listeners isolated from customer traffic. An older backup
can still contain a working key that the publisher revoked later.

1. Use the independent security record for the affected issuer and publisher
   Space. Match each successful `application.key.revoke` after the recovery
   point to the original application, key ID and request ID. The Space audit
   endpoint accepts `GET /v1/spaces/{space_id}/audit-logs?action=application.key.revoke`.
   Review all pages. An audit from the restored database alone cannot reveal
   missing events.
2. With the publisher's current `auth.applications:manage` authority, read
   `GET /v1/applications/{app_id}/api-keys`. Match the exact key ID. For a
   matching active key, call `POST /v1/applications/{app_id}/api-keys/{key_id}/revoke`
   with a new request ID. Skip keys already revoked. If the result is
   uncertain, read the key list and audit before sending another write.
   Investigate missing records or mismatched identities in isolation.
3. Check the returned `revoked_at` and the recovery audit against the
   original record. Complete reconciliation of all other post-backup changes
   before reopening traffic. This procedure covers explicit revocations.
   A rotation or change of grants requires its own review.

Run `go test -race ./cmd/evenrel -run '^TestApplicationKeyRevocationAfterRestore$' -count=1`
with Docker. The rehearsal backs up two active test keys, revokes one on the
source and restores the older snapshot on another PostgreSQL instance.
It checks that a different publisher cannot revoke the key, then applies the
source audit decision and verifies HTTP 401 for the retired key and HTTP 200
for the retained key at `GET /server/v1/key` on both deployments.

### Find and install an application

Use `GET /v1/spaces/{id}/installable-applications` with `auth.applications:manage`
at the intended target. Set `scope` to `space` (default), `space_tree`, `group` or
`group_tree`. Include `anchor_group_id` only for the two group scopes. Select the
application by ID, review its entire published `manifest_permissions` and use
the same Space, scope and group for the installation.

Complete the usual `installations.create` step-up as a human. Send
`POST /v1/spaces/{id}/installations` with `application_id`, `scope` and any required
`anchor_group_id` in the JSON body. Pass the chosen `manifest_etag` unchanged in
`If-Match`. On HTTP 412, fetch the candidates again and review the new permissions.
Discovery grants no authority. Installation checks the current permissions,
assignment rights and any overlapping installation under lock. Clients that omit
the header retain the previous behavior of installing the latest published manifest.

### Review permissions added to an installed application

Read `GET /v1/spaces/{id}/installations` with `auth.members:read`. Each installation
shows its `approved_permissions` and the complete `approvable_permissions` added by
the published manifest. An empty array means there is nothing to review. Unpublished
proposals never appear in this list or affect its `manifest_etag`.

Show the administrator both lists, the target Space and the installation scope. On
confirmation, send an empty `PUT /v1/spaces/{id}/installations/{ins_id}/approvals`
with `If-Match` set to that installation's `manifest_etag`, including its double quotes.
EvenRel rechecks management and assignment rights in the transaction. On HTTP 412,
reload and ask the administrator to review the updated permissions. Use a new
idempotency key for a new decision. Omitting the header preserves the legacy
behavior of approving the current published manifest without checking its version.

### Keep one-time credentials out of retries

Disable automatic retries and omit `Idempotency-Key` when creating or rotating
an Agent key or SCIM directory token, starting TOTP enrollment, generating
backup codes, issuing an application API key, or issuing a confidential OAuth
client secret. Even an empty header returns HTTP 400 before these operations
use the step-up proof or access replay storage. Directory configuration changes
without token rotation still support conditional retries with the same `If-Match`.

### Issue application API keys

Use a publisher session with `auth.applications:manage`. Choose the installation
scope explicitly. An absent or empty `restrict_to` includes all eligible current
and future installations. Each entry needs a `space_id` and an explicit
`include_descendants` flag. Only a `space_tree` installation permits `true`.
Coverage follows the named installation root. Removing the tree and installing
the application separately in a child requires a key that covers the new root.

Store the secret in a backend secret manager. After an
uncertain response, check the published key list and audit records before acting.
Revocation invalidates the current secret and all versions in the 24-hour grace period.

On upgrade, deployments that previously sent this header should review affected
issuance and rotation records by request metadata without printing response bodies.
The new guard blocks replay. It leaves older database records and backups untouched.
Follow the deployment's credential replacement and data retention procedures for
affected keys.

### Integrate application sign-in

1. Register an application with its exact HTTPS callback and `human_oidc_enabled: true`.
   An application that only signs users in can supply an empty permission manifest.
   Select `client_secret_basic` for a confidential server client and securely retain the
   one-time client secret. The publisher's `GET /v1/spaces/{id}/applications` and
   `PATCH /v1/applications/{app_id}` responses include `token_endpoint_auth_method`.
   Offer secret rotation only for active clients with `client_secret_basic`.
   The method `none` identifies a public OAuth client. Application visibility
   controls installation and is independent of this method.
2. Load the issuer's OpenID configuration from `/.well-known/openid-configuration`.
   Begin a code request with `scope=openid`, unique state and nonce, and a PKCE S256
   challenge. Navigate the user's browser to the advertised authorization endpoint. With an HTTPS
   issuer and a build that includes the hosted bundle, enter an email and choose **Continue**
   for password and any enrolled TOTP factor. Browsers with native WebAuthn JSON support
   also offer **Sign in with a passkey**. Use an existing discoverable passkey registered for
   this issuer through `POST /v1/me/factors`. After cancellation or expiry, retry with a fresh
   challenge or choose **Use password instead**. Both start a new interaction for the original
   application request. For a verified domain that requires SSO, EvenRel sends the user to the
   configured OIDC or SAML provider. When a verified domain offers optional SSO, the user can
   choose **Sign in with your organization** after entering their email address. EvenRel resumes the
   same browser interaction after SSO. The user sees the application name, account and requested
   information before choosing **Allow sign-in** or **Deny**.
3. Receive the browser at the registered callback. Approval includes the code and original state.
   Denial includes `error=access_denied` and the original state.
   Verify state, exchange the code with its original callback and PKCE verifier, and validate
   the signed ID token against the issuer's JWKS, issuer, audience, expiry and original nonce.
4. Use the returned access token with UserInfo for approved claims. To roll a confidential
   client's credentials, use `POST /v1/applications/{app_id}/oauth-client-secret/rotate`
   with request-bound step-up and choose the old secret's overlap window.

Build the binary with `make build` or the Dockerfile to include the hosted bundle. Serve the
principal listener through a TLS proxy at the exact public `EVENREL_ISSUER` origin.

For deployments behind a reverse proxy, set `EVENREL_PRINCIPAL_TRUSTED_PROXY_CIDRS`
to the comma-separated CIDRs of the proxies that carry `X-Forwarded-For` to the principal
listener. Use narrow ranges dedicated to trusted proxies and restrict access to the listener.
The external proxy should replace caller-supplied forwarding headers with its observed peer
address. Each trusted internal proxy appends the address of its immediate peer. EvenRel checks
the socket peer and walks the chain from right to left to find the first address outside the
trusted ranges. Principal transport limits and account sign-in and recovery use that address.
An empty setting or an unusable chain uses the socket peer. Application key source restrictions
and the server and operations listeners keep using their own socket peers.

To enable workspace bootstrap, set `EVENREL_WORKSPACE_BOOTSTRAP_APPLICATION_ID`
to an approved public confidential OIDC application's `app_…` ID. Configure
`EVENREL_WORKSPACE_BOOTSTRAP_OWNER_PERMISSIONS` as a comma-separated list of active,
delegable business permissions for the human owner. The application manifest includes
`auth.authz:check` and the user approves the `workspace_bootstrap` scope. Load the settings
by restarting the deployment. The resulting Space belongs to the verified user, and the
system installation grants the configured application authorization checks within it.

With `EVENREL_WORKSPACE_BOOTSTRAP_VERIFY_EMAIL=true`, the configured application
can submit a one-time `verification_token` to `POST /oauth/workspaces/bootstrap` with
`client_secret_basic`. Verification and the default workspace commit together. The response
contains the workspace receipt and the recipient signs in through the regular account flow.
The application can recover the default receipt with a valid, consented OIDC access token.

For an existing workspace, an authorized deployment operator can grant additional
permissions from the configured workspace owner policy through the local CLI.

```sh
evenrel operator grant-workspace-owner \
  --user-id "$OWNER_USER_ID" --space-id "$OWNER_SPACE_ID" --member-id "$OWNER_MEMBER_ID" \
  --permission reports:read
```

Use the existing bootstrap receipt IDs and provide `--workspace-key` for an
additional workspace. The command records a separate, scoped grant and audit
event for the original verified owner. Repeating the same grant preserves its
ID and cannot restore it after revocation.

To enable additional workspaces, set `EVENREL_WORKSPACE_BOOTSTRAP_ADDITIONAL_LIMIT`
to a positive per-user limit. Apply the current database migration before enabling this
setting. The application submits the usual `access_token` and a stable 32-character
lowercase hexadecimal `workspace_key`. A replay retains the original workspace. The
receipt and its capacity usage are retained after the installation or membership ends.
Once keyed receipts exist, use a revision that supports receipt keys for an in-place
rollout. Older revisions select the default receipt by application and user alone.

The HTTP Compose default supports the authorization JSON API. API clients can request JSON
explicitly and submit their authenticated consent to `POST /oauth/authorize` with a user access token.

### Configure account emails for an application

For an identity deployment that serves an application's account experience, set the display
name and the application's account pages in the EvenRel process environment.

```dotenv
EVENREL_ACCOUNT_NAME="Example Workspace"
EVENREL_EMAIL_VERIFY_URL=https://accounts.example.test/verify-email
EVENREL_PASSWORD_RESET_URL=https://accounts.example.test/reset-password
```

The name appears in verification and recovery mail and on new TOTP authenticator entries.
SMTP uses the separately configured `EVENREL_SMTP_FROM` address and requires TLS.
The default uses STARTTLS. For an implicit TLS endpoint, set
`EVENREL_SMTP_IMPLICIT_TLS=true` and the provider's port, commonly `465`.
Each account page must use an absolute HTTPS URL with a host and without user info, query,
or fragment. The service appends the one-time token as `#token=…`. The application reads the
fragment and submits the token using the public principal API at `/v1/auth/email/verify` or
`/v1/auth/password/reset`. The reset request also requires the new password.
To recover a missing or expired verification email, submit the email address and
account password to `POST /v1/auth/email/resend`. It acknowledges the request and
queues a new link for an unverified pending account after checking its password.
The new delivery and the expiration of older links commit together.

Account settings can ask users to confirm a new authenticator before enabling it.
Complete step-up for `me.factors.create` with `{ "kind": "totp", "name": "…" }`.
Post that name to `/v1/me/factors/totp/setup` to receive the one-time setup key
and its five-minute setup identifier. Submit the identifier and an authenticator
code to `/v1/me/factors/totp/confirm` in the same session. A user can return to
account settings later and start again if they close the setup screen.

These settings apply to the identity deployment. The default display name is EvenRel. For
each message whose URL is unset, mail includes the token for manual entry. A deployment's
OIDC issuer and WebAuthn relying party use their existing configuration.

## Application backends

The [Python SDK](sdk/python/README.md) offers synchronous and asynchronous
clients for application access token verification, single checks and batch
checks. Use `uv sync --locked` in `sdk/python` for local development.

The [JavaScript and TypeScript SDK](sdk/js/README.md) supports application
access token verification and live single and batch checks on Node and Bun.
Build it with `cd sdk && bun install --frozen-lockfile && bun run build`.
Keep the API key and this client on the trusted application server.

The independent [Go SDK](sdk/go/README.md) verifies application access tokens
against a configured issuer and makes single or batch authorization checks
against the server listener. Its optional [MCP wrapper](sdk/go/README.md#protect-an-mcp-tool)
checks Agent permission before running a tool and requests human approval
when the action requires it. Reuse a client for its signing-key cache. Check
permissions online before acting and stop on any error. The module is available
from this checkout and has no published release yet.

## Verify a checkout

Run `go run ./cmd/evenrel verify --json` to check the route declarations
compiled into the binary. The command registers the same principal, server and
operations handlers as `serve`, including the protocol endpoints and JWKS.
It opens no listeners or database connections. Each listener must have a
nonempty set of declarations with unique operation names and matching handlers.
Exit status 0 means those checks passed. The report gives the total `routes`
and counts by `planes`. A registration or validation failure exits with status 1
and returns `VALIDATION_FAILED` with a suggested correction in JSON mode.

The scope is `route_declarations` and `integration` is `not_checked`. This
command does not exercise authorization, validate tokens, scan client bundles,
or verify a deployed application. For the [Invoice SaaS read check](examples/invoice-saas/README.md#verify-reads-and-audits),
use `evenrel verify invoice-read --json` with trusted origins, two invoices
and short-lived tokens on standard input. This separate command performs real
HTTP reads and checks the corresponding audit entries.

To check an existing HTTP or Go SDK denial without replaying the request, run
`evenrel verify authz-denial --json --principal-origin <origin> --space-id <space>`.
Pipe one JSON object to standard input with a short-lived `audit_token` authorized
for the target Space, `application_id`, resolved `member_id`, `action`, `resource`
and the original `decision` object. Use the HTTP response's `data` or the SDK's
serialized decision. Include `request_id` when available. The command checks
one matching denial, its policy version and the recorded owner chain using a
single GET. The audit does not identify the caller's SDK or prove an allow.

For a complete input and the corresponding audit event, see `denialInput`
and `denialEvent` in the [CLI tests](cmd/evenrel/verify_denial_test.go).
Use the identifiers and decision from the same request.

After building a browser client, check for plaintext EvenRel application
keys in its output and the local Git index and tracked files. For this checkout
run `go run ./cmd/evenrel verify app-keys --json --repository . --client-dist web/dist/hosted`.
Use a trusted repository root and a relative build directory inside it. This
read-only check needs Git 2.45 or later. It disables lazy fetching and prints
neither filenames nor key material. A match or incomplete check exits with
status 1. Remove any exposed key, rotate it and rebuild. The check excludes
Git history, untracked files outside the build, and encoded or split secrets.

Install the Go version declared in [go.mod](go.mod), Git 2.45+, Bun 1.3.14,
Node 24, uv 0.12.5, Python 3.12, Make and Docker. Run `make check`
from a clean checkout for generated-file consistency, frontend checks and build, lint,
the application key check, race-enabled tests, vet and vulnerability checks. Integration tests start disposable PostgreSQL
containers. The race-enabled suite allows 25 minutes per package for the real-time TOTP and
multi-process tests.

Run `make go-sdk-check` to check just the Go SDK module, including its tests
against the published [server contract](openapi/server.json). The full
`make check` also runs its HTTP and PostgreSQL integration test.

Run `make js-sdk-check` for the JavaScript SDK build, Node and Bun tests
and real authorization checks against a disposable PostgreSQL deployment.
The `sdk/` workspace has its own `bun.lock`. The SDK's generated server
types and `dist/` directory are local build output.

Run `make python-sdk-check` for strict type checking, pytest and real
authorization checks from synchronous and asynchronous Python clients.
The `sdk/python/` project uses `uv.lock`. Generate Pydantic models through
`make gen` and keep the generated models with the matching server contract.

Run `make gen` after changing a migration, query or HTTP type. It uses the pinned Go tools
and locked dependencies to regenerate the database code, schema snapshot, OpenAPI documents,
hosted principal types and backend SDK types. Run `(cd web && bun run gen --check)`
to verify the generated types against `openapi/principal.json` without rewriting them.

Run `make web-check` to install the locked dependencies, generate the principal types,
typecheck the hosted app, run its unit tests and build it. The command requires the
`web/` workspace. For the hosted page, install Playwright Chromium after this check and
run the browser gates.
The workforce gates start disposable Keycloak instances for OIDC and both SAML request bindings.
After `make web-check`, the separate distribution test uses the Docker CLI and a Linux container
engine to build the repository Dockerfile and start its packaged executable. It compares that
image with a standard embedded binary and a Go-only binary behind a local HTTPS issuer.
It uses a temporary Go build overlay to omit generated assets and removes its local test image.
No deployment credentials or registry push are needed.

```sh
(cd web/hosted && bun x playwright install chromium)
go test -tags browser -race ./cmd/evenrel -run '^TestHostedOIDCThroughPublicProcess$' -count=1 -timeout=5m
go test -tags browser -race ./cmd/evenrel -run '^TestHostedOIDCPasskeyThroughPublicProcess$' -count=1 -timeout=5m
go test -tags 'browser distribution' -race ./cmd/evenrel -run '^TestHostedDistributionThroughPublicProcess$' -count=1 -timeout=15m
go test -tags 'interop browser' -race ./internal/protocol -run '^TestHostedWorkforceOIDCReturnsFromKeycloak$' -count=1 -timeout=6m
go test -tags 'interop browser' -race ./internal/protocol -run '^TestHostedWorkforceSAMLReturnsFromKeycloak$' -count=1 -timeout=6m
go test -tags 'interop browser' -race ./internal/protocol -run '^TestHostedWorkforceOptionalSignInFromKeycloak$' -count=1 -timeout=6m
```
