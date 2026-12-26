# Operate EvenRel

[EvenRel](../README.md) · [First operator](#create-the-first-operator) · [Production](#prepare-a-production-deployment) · [Rolling updates](#rolling-updates) · [Recovery](#back-up-and-restore-evenrel)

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
| 8080 | Account and Agent access, OAuth, SSO and discovery | [Principal API](../openapi/principal.json) |
| 8081 | Application backend checks, introspection and audit | [Server API](../openapi/server.json) |
| 8082 | Operator authentication and deployment policy | [Operations API](../openapi/ops.json) |
| 8090 | Health, readiness and metrics | `/healthz`, `/readyz`, `/metrics` |

The Compose issuer is `http://localhost:8080`. Stop the stack with
`docker compose -f docker-compose.dev.yml down` to preserve the named volume.

## Create the first operator

Public registration starts closed. In a private terminal on the deployment host, initialize
the default Space and application once. Store the application key printed by `init`. Then
create the first operator. The Compose example reads a password from a private
file containing one line. Set `OPERATOR_PASSWORD_FILE` to that path and substitute the
intended operator's address.

```sh
docker compose -f docker-compose.dev.yml exec -T evenrel evenrel init
docker compose -f docker-compose.dev.yml exec -T evenrel evenrel operator bootstrap \
  --email owner@example.test --password-stdin < "$OPERATOR_PASSWORD_FILE"
```

The bootstrap command displays the operator's TOTP enrollment secret and its bootstrap API
key once. Enroll the factor, store the key securely and sign in using the password and
current TOTP code at `POST /ops/v1/auth/sign-in` on port 8082. A second bootstrap is refused.
Use the operations API to manage further operators, allowed origins, registration and session
policy. The Compose credentials and process-local signing key are for local development.

For a standalone deployment, run `evenrel init` and `evenrel operator bootstrap`
on the trusted host with the same arguments, omitting the Compose prefix.
Use `--user-id` instead of `--email` and `--password-stdin` to promote an
existing account with an independent local password and no external identity or
directory management. See the [Invoice SaaS backend](../examples/invoice-saas/README.md)
for an application with its own database and live authorization checks.

## Manage sign-in plugins

Keep at least one tested local Operator account and its [recovery procedure](#recover-a-locked-out-deployment-operator)
available independently of the upstream providers. Grant
`ops:plugins:authentication` only to Operators authorized to approve identity
issuers. Use the [installation guide](../plugin/README.md) and inspect the exact
callback base, client and publisher before enabling an installation. Every change
uses `ops.plugins.change` and a single-use step-up over the complete request.
Treat request bodies and callback query strings as sensitive in proxies and logs.

The deployment data key encrypts client secrets and pending challenge payloads.
Rotate a client secret in place. A version change is allowed only within the
same signed trust policy. Secret rotation, upgrade and rollback preserve
existing sessions and token refresh. Restart pending sign-ins after a change.
For a different client, sector, callback base, mapping
or network policy, approve a new source and let users link it explicitly. Establish
another working sign-in method for affected users before planned retirement.
Disabling revokes sessions from that source and rejects pending exchanges. Enabling
it again preserves identity bindings. Uninstalling clears the credential and
retires the source permanently. Reinstallation generates a fresh namespace.
Neither operation removes Users, Space installations or deployed services.

Before retiring a provider, run `evenrel plugin list --ops-url "$OPS_ORIGIN"`
with the Operator session on stdin. Each installation's `removal_impact`
reports linked Users, Users without an alternative and live sessions from
that source. The counts include historical bindings and suspended accounts
so a later return to service is possible. They reveal no names or subjects.

1. Verify an independent sign-in method for each affected User. If needed,
   enable another approved provider with a different signed name on the
   same callback base. Ask Users to
   [link it from their current account](integration.md#provider-sign-in-from-a-backend)
   and confirm a fresh sign-in resolves to the same User ID.
2. Wait for `users_without_alternative` to reach zero. The check accepts an
   enabled linked source on this callback base or an email and local password
   with no forced reset. It conservatively excludes passkeys because availability
   depends on the sign-in surface. Neither TOTP nor a backup code replaces
   the first factor. Test the alternative with the actual application.
3. Disable first. Every withdrawal checks again in the transaction. On
   HTTP 409 reread the counts and finish migration. Keep the original
   installation disabled until fresh sign-ins work for the intended Users.
   Then uninstall with its latest revision.

For a **same-name replacement**, such as a new Google client ID, stage the
new installation disabled and register its new callback. Only one enabled
source per callback base can have that name, ignoring case. The name is
signed and has no installation override. Complete steps 1 and 2 before
disabling the original source. Enable the replacement, then have Users
sign in with the independent method and link the new source to their
existing account. Verify the original User ID before uninstalling the old
source. Keep the independent method available throughout the switch.

To roll back a planned switch, check the replacement's own removal impact
before disabling it, then enable the original installation. Previously
revoked sessions stay revoked. Start a fresh sign-in.

On publisher key compromise, run `evenrel plugin revoke-key` with the independently
verified public key and fingerprint. All versions under that key are blocked.
Active installations using it are revoked, credentials cleared and their sessions
revoked, even for Users without a fallback. A single-source preview cannot
predict the combined impact across the publisher. Users with an independent
method can sign in and link a newly approved provider. Without that proof
the account stays inaccessible. Never restore a revoked key or relink by
email. Review the audit log and upstream authorizations. Reapply revocations
before restoring traffic from a database backup taken before the incident.

The login-method and plugin migrations allow null email and password columns.
Older binaries cannot read all new Users. Follow the [schema change precautions](#rolling-updates)
before enabling external registration. Retain a verified database backup and
the encryption keys. Keep plugins disabled until every serving node understands
the schema and the new session evidence.

## Prepare a production deployment

Use the [Dockerfile](../Dockerfile) or `make build` to include hosted sign-in.
Supply the settings in [`.env.example`](../.env.example) through the process
environment. Keep credentials in a secret store.

- Set `EVENREL_ENVIRONMENT=production`. Put the principal listener behind
  HTTPS at the exact `EVENREL_ISSUER` origin. Keep the Server, Operations and
  Health listeners private. See [trusted proxies](integration.md#trusted-proxies).
- Use a separate database and credentials for each customer instance. Provision
  the roles and [signing keys](#provision-signing-keys) before starting service.
- Set `EVENREL_SESSION_HMAC_KEYS` to a comma-separated list of strong keys,
  at least 32 bytes each. Use independent base64-encoded 32-byte keys for
  `EVENREL_DATA_KEY` and `EVENREL_SIGNING_KEY_ENCRYPTION_KEY`.
- Configure `EVENREL_SMTP_HOST` and `EVENREL_SMTP_FROM` for
  [account mail](integration.md#configure-account-emails-for-an-application).
  Production requires both settings.

Set `EVENREL_HEALTH_ADDR=127.0.0.1:8090` on a production host to keep
health and metrics on loopback. The default `:8090` supports container and
development networks that enforce their own listener exposure.

## Separate production database credentials

Provision `evenrel_owner` and `evenrel_app` in PostgreSQL 17 or later. Run
`evenrel migrate` in a job with the service settings and the owner connection in
`EVENREL_MIGRATION_DATABASE_URL`. Keep the owner URL in the migration job's
secrets. Set `EVENREL_DATABASE_URL` to the runtime connection in both the
job and the service. Run `evenrel doctor` to check that connection and
`evenrel serve` to start the service without the owner URL.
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
requires distinct roles when both URLs are configured in production.

## Provision signing keys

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

## Upgrade an existing installation to EvenRel

Use the `evenrel` executable and the `EVENREL_` settings listed in
[`.env.example`](../.env.example). Replace the previous product prefix on **all**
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

## Expired sign-in attempts

Sign-in attempts expire after five minutes for a passkey and ten minutes for
a password or external login awaiting MFA. Expiry blocks further use even
when the worker is offline. New attempts omit the IP address and user agent.

River schedules `sign_in_attempt_expiry` at startup and every minute. After
expiry, it clears the normalized email, user ID, target Space ID, temporary
passkey state and any IP address or user agent written by older versions.
Each job handles up to ten batches of 1,000 attempts, skipping rows locked
by other transactions. Backlogs, locks and outages can delay cleanup.
The workflow ID, timestamps, outcome, method, failure count and any
external source ID and revision remain. OIDC requests can still reference
the attempt. This operation does not erase sessions, audit events, logs,
backups or third-party records.

Use this read-only check after upgrades and isolated restores. Investigate
an increasing backlog or a persistent oldest timestamp by checking the
River worker, failed jobs and database locks.

```sql
SELECT count(*) AS pending, min(expires_at) AS oldest_expiry
FROM sign_in_attempts
WHERE expires_at <= statement_timestamp()
  AND (user_id IS NOT NULL OR email_normalized <> '' OR ip IS NOT NULL
       OR user_agent IS NOT NULL OR target_space_id IS NOT NULL OR passkey_session <> '{}'::jsonb);
```

## Temporary records

River schedules `temporary_data_expiry` on startup and once a minute.
The application role removes eligible rows from the live database in up
to ten batches of 1,000 per table per run. It skips locked rows and
retries on later runs. Credentials stop working at expiry independently
of cleanup. An outage, backlog or lock can delay actual removal.

| Record | Eligible for removal | Purpose and boundary |
| --- | --- | --- |
| Authenticator app setup | Five minutes after setup starts | The encrypted setup key is cleared on confirmation. The receipt allows a retry until expiry. The enrolled factor remains. |
| Passkey registration | Five minutes after the challenge starts | The temporary name, session data and references expire even if registration succeeds. The credential remains. |
| Authentication plugin request | Five minutes after the request starts | A matching callback consumes the state immediately. Abandoned requests include encrypted exchange data and binding digests. Identity links remain. |
| Email verification | 24 hours after issuance or earlier invalidation on replacement | Removes the token digest and user reference, including spent links. The account remains. |
| Password reset | One hour after issuance | Removes the token digest and user reference, including spent links. Session revocations remain. |
| API replay cache | 24 hours after reservation or renewal | Removes the request digest, key, path and cached response. Check the operation's result before retrying outside the replay window. |
| Rate limits | 48 hours after the counter window starts | Removes old counters and their keys. The retention window covers every current limit window. |

Registration and invitation registration share an email digest for rate
limiting. Treat digests as personal data. A new attempt carries forward
the current window's previous count and replaces its plaintext key.
Other legacy keys expire on the same 48-hour schedule.

Encrypted delivery jobs have separate retention. River keeps completed
and cancelled jobs for 24 hours after finalization and discarded jobs for
seven days. Pending retries, mail already delivered, provider records,
database backups and logs have separate lifecycles. Restrict access to
database history and keep query parameters out of logs.

Use an aggregate query to check overdue rows after a restore or upgrade.
Run it away from peak traffic as the check can scan tables. Compare results
across successive worker runs. Check River failures and database locks if
the oldest overdue rows persist.

```sql
SELECT source, count(*) AS pending, min(expires) AS oldest_expiry
FROM (
    SELECT 'totp' AS source, expires_at AS expires FROM totp_enrollments
    UNION ALL SELECT 'passkey', expires_at FROM passkey_challenges
    UNION ALL SELECT 'plugin', expires_at FROM plugin_challenges
    UNION ALL SELECT 'verify', expires_at FROM email_verification_tokens
    UNION ALL SELECT 'reset', expires_at FROM password_reset_tokens
    UNION ALL SELECT 'replay', expires_at FROM idempotency_keys
    UNION ALL SELECT 'limit', window_start + interval '48 hours' FROM rate_limit_buckets
) AS records
WHERE expires <= statement_timestamp()
GROUP BY source;
```

## Upgrade from schema 0098

Migration 0099 adds an index on expiry time and attempt ID for rows still
holding temporary details. The previous index omits consumed and locked
attempts. Using it alone would require repeated scans of historical rows.
Building the new index blocks writes to `sign_in_attempts` until commit.
Readiness requires the exact embedded migration version. Plan a coordinated
cutover for this change. The same-schema rolling procedure below applies
again once all replicas support the new schema, registration counter
format and both River jobs.

1. Rehearse on an isolated restored copy. Measure index build time, disk
   usage and cleanup backlog. Take a verified backup and prepare a fallback
   build that understands migration 0099, digest-based registration
   counters, `sign_in_attempt_expiry` and `temporary_data_expiry`. Review
   the above removal schedule and any preservation duties before starting
   workers. Rows already removed cannot be recovered by switching binaries.
2. Drain requests and stop existing replicas and workers. Run
   [the migration job](#separate-production-database-credentials) with
   bounded PostgreSQL lock and statement timeouts based on the rehearsal.
   The migration changes no existing rows.
3. Check the applied version and index validity. If lock acquisition failed
   and 0098 remains current, restart the previous deployment or resolve the
   lock and retry. For an interrupted connection, first check the committed
   state. Never mark a version as applied by hand.
4. After 0099 commits, start the compatible build. The worker checks the
   schema version before clearing expired details. Check `/readyz`, sign-in,
   session refresh, authorization and the backlog before reopening traffic.
5. If startup fails after migration, use the compatible fallback or a forward
   fix. A 0098 binary fails readiness. Cleared fields cannot be recovered
   by switching binaries. After an isolated restore, reapply revocations and
   check cleanup progress before routing traffic to that database.

## Rolling updates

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
   health listener private. If a probe fails, leave the old routing in place.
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

## Recover a locked-out deployment operator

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

## Download audit records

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

## Back up and restore EvenRel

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

### Restore in isolation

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

### Replay offboarding missing from an older snapshot

Keep the restored service private. From the authoritative directory, obtain each confirmed
departure's stable `externalId` and its directory assignment. Use the corresponding restored
directory's current SCIM bearer credential through your secret store. Work on the isolated
recovery URL and retain a record of the authoritative changes you reconcile.

1. Send `POST /scim/v2/{dir_id}/Users/.search` with `Content-Type: application/scim+json`.
   JSON-encode the external ID before appending it to `externalId eq `, then
   encode the complete request body. Ask for `id`, `externalId`, `active` and `meta`.
   Set `count` to 2 so a second match is visible. Proceed only when `totalResults` and the
   length of `Resources` both equal 1, the external ID matches exactly, and the
   result includes both an ID and a version.

2. If the restored user is active, send `PATCH /scim/v2/{dir_id}/Users/{id}` using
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

### Reconcile SCIM directory credentials rotated after the backup

A backup taken before a directory token rotation contains the original credential digest.
In an isolated restore, that credential can authenticate again. Identify affected directories
from the source rotation audit and provisioning records. Keep synchronization paused while
an authorized administrator reconciles each directory on the recovered service.

1. Complete TOTP step-up for `directories.list` with the operation and `space_id` in the
   request. Read `GET /v1/spaces/{id}/directories` and match the directory ID. Use the
   recovered row's `version` to construct the management validator, for example `W/"1"`.
2. Complete a fresh step-up for `directories.update` in the recovered administrator session.
   Its request contains `operation`, `space_id`, `directory_id`, the numeric `version`,
   `name: ""`, `rotate_token: true`, `sso_connection_id: null` and `sso_identity_claim: null`.
   Send `PATCH /v1/spaces/{id}/directories/{dir_id}` with that `If-Match` and
   `{"rotate_token":true}`. On HTTP 412, read the current recovered version and reauthorize.
   Store the one-time token in the provisioning connector's secret store.
3. Read a known SCIM user using the new credential. In a rehearsal with dedicated credentials,
   confirm both earlier tokens receive HTTP 401 on the recovered service. Check its Space
   audit log for a successful `directory.token.rotate` event with the directory and request
   IDs. Resume provisioning against the recovered service after reconciliation.

### Reconcile application keys revoked after the backup

Keep restored listeners isolated from customer traffic. An older backup
can still contain a working key that the publisher revoked later.

1. Use the independent security record for the affected issuer and publisher
   Space. Match each successful `application.key.revoke` after the recovery
   point to the original application, key ID and request ID. The Space audit
   endpoint accepts `GET /v1/spaces/{id}/audit-logs?action=application.key.revoke`.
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
