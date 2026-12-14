# Workforce sign-in and directory provisioning

[EvenRel](../README.md) · [SAML setup](#register-a-saml-service-provider) · [SCIM searches](#search-users-and-groups) · [Certificate monitoring](#monitor-saml-certificate-coverage) · [Restore a directory](operations.md#reconcile-scim-directory-credentials-rotated-after-the-backup)

## Set up workforce sign-in

Use a Space administrator session with `auth.connections:manage` on the
[Principal API](../openapi/principal.json).

1. Complete request-bound step-up and create an OIDC or SAML connection with
   `POST /v1/spaces/{id}/sso-connections`. Register the [OIDC client](#register-an-oidc-client)
   or [SAML service provider](#register-a-saml-service-provider) with your identity provider (IdP).
2. Complete a fresh step-up for `directories.create` and send
   `POST /v1/spaces/{id}/directories` without `Idempotency-Key`. Set
   `sso_connection_id` and select a stable `sso_identity_claim`. Store the
   one-time SCIM token in the provisioning connector's secret store.
3. Provision the employee through `/scim/v2/{dir_id}/Users`. The employee's
   `externalId` must match the selected IdP claim exactly.
4. Start a sign-in with `GET /v1/sso/{connection_id}/start` and submit the
   IdP response to `POST /v1/sso/{connection_id}/callback`. Refresh the
   resulting session at `/v1/auth/refresh`.

For hosted sign-in, an employee enters an email address from a verified domain.
If the domain requires SSO, EvenRel sends the browser to the IdP and resumes
application consent in the same tab. The registered connection and verified
upstream credentials determine which account signs in.

## Register an OIDC client

Use `/oidc/upstream` on the exact HTTPS issuer origin for the hosted OIDC
callback. Register the client with `client_secret_basic`. If the IdP requires
POST authentication, set `token_endpoint_auth_method` to `client_secret_post`.
EvenRel checks the method against discovery before requesting or exchanging a code.

## Register a SAML service provider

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

## Suspend or reactivate an employee

On departure, use SCIM to set `active=false` with the current resource ETag
in `If-Match`. On commit, the binding's sessions and refresh credentials lose
online access, including sessions that switched members. After reprovisioning,
the employee must sign in again.

Reactivation checks whether the directory configurator still has authority
over the returning member's permissions and assignments. If necessary,
restore that authority or have an authorized configurator rotate the directory
token. Retry with the current SCIM version. Rights tied to deleted groups
remain on record but cannot be exercised and do not block reactivation.

Resolve any single-binding member held by another user first. If an administrator
already restored this user's binding, reactivation preserves it and its expiry.
Both the member and the user must be active.

## Update SCIM profiles

Use a single UTF-8 JSON object with unique field names at every level,
including Group members. EvenRel rejects duplicate names even if the
capitalization or JSON escaping differs. Check connector templates before upgrading.

- A PATCH with no supported changes preserves the version and modification
  time. It still requires a valid token and current `If-Match`. Repeating
  `active=false` revokes any binding restored during inactivity.
- Set `title` on create, replace or PATCH. Read it through the User projection.
  To clear it, remove it with PATCH or omit it from a full replacement.
- `phoneNumbers` holds directory data only. A phone entry cannot establish
  a verified sign-in or recovery factor.
- Each Group member's `$ref` identifies a User in this directory. Echo the
  returned path, use `Users/<id>` relative to the directory root or use the
  same path under the configured issuer. The reference must match `value`.
  EvenRel never fetches it.

## Search Users and Groups

Use a collection GET or `POST .../.search` with the directory token. Both accept
the same filters, including attributes qualified with the matching core schema URI.
Search always returns current results, even when repeating an `Idempotency-Key`.
Upgrade all serving nodes before enabling new filters.

| Resource | Filter | Result |
| --- | --- | --- |
| Users and Groups | `id eq "<id>"` | Exact SCIM resource ID |
| Users and Groups | `displayName eq "Operations"` | Case-insensitive match. Use `co`, `sw` or `ew` for substring, prefix or suffix. |
| Users | `emails.value eq "user@example.test"` | Profile address in this directory, independent of login addresses |
| Groups | `members.value eq "<user id>"` | Direct directory memberships, including retained memberships of inactive users |
| Users | `groups.value eq "<group id>"` | Direct members of a directory Group |
| Users | `name.givenName pr and title pr and active eq true` | Active users with both fields populated |
| Groups | `members pr` | Groups with direct members, even when requesting only `attributes=id` |

Presence (`pr`) is evaluated before paging and field selection. Inactive users
match `active pr`. Removed fields and empty memberships do not match. Group reads
and write responses support `attributes` and `excludedAttributes`. Omitting the
whole `members` field from a read avoids loading the membership list.

## Handle directory errors

For failed writes, inspect the SCIM error `status` and optional `scimType`. Fix the document
structure (`invalidSyntax`), path (`invalidPath`), filter (`invalidFilter`) or data (`invalidValue`)
before retrying. Check the current resource for `noTarget` or `mutability`. A `409 uniqueness`
means an identifier is already in use or reserved. Reconcile against the directory's existing
record and never assign the identity to another user. Other conflicts can also return `409`
without a type. For `412`, read the latest resource and regenerate the change against its ETag.

GET and `.search` use a ten-second timeout for directory reads. If storage
is unavailable, retry HTTP 503 responses after service recovers.

## Upgrade existing connections

- Migration `0068` revokes enterprise SSO sessions whose original binding was
  unrecorded. Deploy the matching binary and plan for fresh sign-ins.
- Migration `0085` defaults existing OIDC clients to Basic. Re-create existing
  connections that need POST authentication.
- Migrations `0089` and `0090` leave phone numbers empty and titles unset on
  existing profiles.

## Monitor SAML certificate coverage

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

### Publish Prometheus metrics

For Prometheus, enable the Node Exporter textfile collector on a private monitoring
host. Set `TEXTFILE_DIRECTORY` to the absolute collector directory.
Schedule the script from the repository root every five minutes. Supply
`EVENREL_DATABASE_URL` and put `evenrel` on the scheduler's PATH. Give the scheduler
write access to the collector directory and give the exporter read access.
Use a monitoring database login with `CONNECT`, schema `USAGE` and `SELECT` on
the `id`, `space_id`, `provider`, `status` and `saml_idp_certificate` columns of
`sso_connections`.

```sh
sh docker/saml-monitoring/publish-textfile.sh "$TEXTFILE_DIRECTORY" 720h
```

Set `--collector.textfile.directory` on Node Exporter to that directory. Scrape it
with the Prometheus job name `evenrel-saml-trust` and load
[`docker/saml-monitoring/rules.yml`](../docker/saml-monitoring/rules.yml) through
`rule_files`. Route the warning and critical alerts to the operating team's
Alertmanager receiver, with resolved notifications enabled.

The script publishes a complete snapshot atomically when the scan succeeds,
including when it finds trust issues. A failed scan preserves the last snapshot.
The rules raise a separate critical alert if the exporter is unavailable or the
snapshot is missing or more than 15 minutes old. Payloads contain only counts,
issue categories, and the monitoring target. Use the JSON check to locate a
connection, rotate through the normal SAML metadata flow, and wait for a fresh
scan to confirm that the alert cleared. Check that the on-call channel receives
warning and resolution notifications.

[Node Exporter textfile collector](https://github.com/prometheus/node_exporter#textfile-collector) · [Prometheus alerting rules](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/)
