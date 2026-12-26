# Integrate with EvenRel

[EvenRel](../README.md) · [Sign-in](#integrate-application-sign-in) · [Install an app](#find-and-install-an-application) · [API keys](#issue-application-api-keys) · [SDKs](#application-backends) · [CLI checks](#verify-a-checkout)

## Integrate an app or build a management console

| Task | Guide | Credentials |
| --- | --- | --- |
| Sign in users and authorize business actions | [Application integration](../skills/evenrel-app/SKILL.md) | User session on the [Principal API](../openapi/principal.json), application key on the [Server API](../openapi/server.json) |
| Manage a deployment and its Spaces | [Management console](../skills/evenrel-admin/SKILL.md) | Operator session on the [Operations API](../openapi/ops.json), Member session on the same deployment's Principal API for Space governance |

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

## Integrate application sign-in

1. **Register the client.** As a publisher with `auth.applications:manage`,
   complete `applications.register` step-up. Send `POST /v1/spaces/{id}/applications`
   with the exact HTTPS callback and `human_oidc_enabled: true`. A sign-in-only
   application can supply an empty permission manifest. For a confidential
   client, select `client_secret_basic` and store the one-time secret securely.
2. **Request a code.** Load `/.well-known/openid-configuration` from the issuer.
   Send the browser to the advertised authorization endpoint with `scope=openid`,
   unique state and nonce, and a PKCE S256 challenge.
3. **Handle the callback.** Verify the original state on success and denial.
   A denial returns `error=access_denied`. On approval, exchange the code using
   the original callback and PKCE verifier.
4. **Verify the identity.** Check the ID token signature against the issuer's
   JWKS. Verify issuer, audience, expiry and the original nonce. Use the access
   token with UserInfo for approved claims.

The publisher's `GET /v1/spaces/{id}/applications` and
`PATCH /v1/applications/{app_id}` responses include `token_endpoint_auth_method`.
The value `none` identifies a public OAuth client. Application visibility controls
installation independently. Only active `client_secret_basic` clients support
secret rotation. Use `POST /v1/applications/{app_id}/oauth-client-secret/rotate`
with request-bound step-up and choose the old secret's overlap window.

### Hosted sign-in and consent

With the hosted bundle on HTTPS, users can choose a sign-in method.

- **Installed providers.** Choose a provider before entering an email. The
  [authentication plugin](../plugin/README.md) returns to the same interaction
  and continues through any required MFA and consent. Requests with `max_age`
  require verifiable authentication time and exclude these provider profiles.
- **Password.** Enter an email and choose **Continue** for a password and
  any enrolled TOTP factor.
- **Passkey.** Browsers with native WebAuthn JSON support offer **Sign in with
  a passkey** for a discoverable credential registered through `POST /v1/me/factors`
  on this issuer. After cancellation or expiry, retry with a fresh challenge or
  choose **Use password instead** to restart the original application request.
- **Workforce SSO.** A verified domain can require an [OIDC or SAML provider](workforce.md).
  For optional SSO, choose **Sign in with your organization** after entering an
  email address. EvenRel resumes the same browser interaction after SSO.

Users review the application, account and requested information before choosing
**Allow sign-in** or **Deny**. The [HTTP Compose setup](operations.md#run-locally)
supports the authorization JSON API. Request JSON explicitly and submit consent
to `POST /oauth/authorize` with a user access token.

The hosted EvenRel wordmark bundles Noto Sans under the SIL Open Font License.
The principal listener serves the notice at `/oidc/assets/noto-sans-OFL.txt`. [Font notice](../web/hosted/public/assets/noto-sans-OFL.txt)

### Provider sign-in from a backend

Use the [principal API](../openapi/principal.json) from a trusted backend. A User
can register directly through a provider. Store the EvenRel User ID as the account
key. Email and password are optional. UserInfo omits missing email claims.
The existing email-based passkey flow requires a User with an email address.

1. Read `GET /v1/auth/providers` with `callback_base` set to the backend's own
   approved callback prefix. Show enabled sources by name. An empty list means
   there are no compatible installations.
2. On a same-origin POST, generate a random 32-byte binding encoded as unpadded
   Base64url. Keep it server-side with an opaque, Secure, HttpOnly, SameSite=Lax
   browser cookie. Call `POST /v1/auth/providers/{id}/start` with `binding` and
   the exact registered `redirect_uri` ending in `/{id}/callback`. Only request
   `allow_registration` after admission. Instance policy still applies. Pass an
   invitation token for invited registration. Applications requiring a verified
   contact can set `require_verified_email` for new Users and offer only sources
   with `trusted_email`. A verified address never links two Users automatically.
3. Bind the returned state to the source and browser. Redirect to
   `authorization_url`. Reject duplicate parameters, errors or missing state.
   Verify the browser cookie, consume the state once and call
   `POST /v1/auth/providers/{id}/complete` with the same binding and redirect URI,
   the code, state and any returned `iss`. Do not replay or use idempotency keys.
   A failed exchange requires a new start. The challenge expires after five minutes.
4. When `next_step` is `totp`, complete `POST /v1/auth/sign-in/{attempt_id}`
   with an authenticator code or a single-use backup code. Only issue the
   application session after EvenRel returns tokens.

Read `GET /v1/me/providers` in a User session for linked methods and
`has_password`. Pass the same `callback_base` as public discovery to limit
linked methods to this application. Omit it for an account-wide list.
A linked provider can be historical. Its `status` may be
`disabled`, `uninstalled` or `revoked`. Use the public list of enabled
providers for the current callback base to offer sign-in, including when
reading older responses without `status`. Link via `POST /v1/me/providers/{id}/link/start` and
`POST /v1/me/providers/{id}/link/complete` within the same session.
Remove a link via `DELETE /v1/me/providers/{id}`. Start and removal require TOTP
step-up for `me.providers.link` and `me.providers.unlink` respectively, with
the exact request object `{"id":"<source UUID>"}`. Removing the last usable
method on the same callback surface is refused. Removing a link revokes its sessions.

For a passwordless User with no TOTP, request `me.factors.create` step-up with
`{"kind":"totp","name":"Phone"}` within five minutes of an external sign-in.
Omit password and code for this first proof. Refreshing a session does not
extend the time window. Complete authenticator setup, then generate and store
backup codes offline. If the device is lost, use one code to finish sign-in
and a different code for the TOTP enrollment proof. Verify the replacement
before removing the old factor and regenerating the backup codes.

### Trusted proxies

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

### Sign-in data

Explain how your deployment uses sign-in data before asking people to sign in.
EvenRel uses the client address for rate limiting. Password, passkey and
external MFA challenges do not save the address or browser user agent in the
attempt record. A successful session can still contain both values so people
can recognize their devices.

Attempts can hold the normalized email, user and Space identifiers, and
temporary passkey data. [Expired attempt cleanup](operations.md#expired-sign-in-attempts)
also covers abandoned attempts and addresses entered for unknown accounts.
Authenticator and passkey setup challenges and abandoned authentication
plugin requests expire after five minutes. Verification links expire after
24 hours and password reset links after one hour. Spent links cannot be
reused. See [temporary records](operations.md#temporary-records) for the
separate cleanup windows for rate limits, API replay and mail delivery.
Describe session and audit retention, log access, backup expiry and how to
request access or deletion separately for your deployment.

## Bootstrap workspaces

To enable workspace bootstrap, set `EVENREL_WORKSPACE_BOOTSTRAP_APPLICATION_ID`
to the `app_…` ID of an approved OIDC application with public visibility
and confidential client authentication. Configure
`EVENREL_WORKSPACE_BOOTSTRAP_OWNER_PERMISSIONS` as a comma-separated list of up to 16
distinct, active and delegable business permissions for the human owner. Include
`auth.authz:check` in the application manifest and ask the user to approve the
`workspace_bootstrap` scope. Restart the deployment to load the settings.
The resulting Space belongs to the verified user. The system installation
allows the configured application to check permissions within that Space.

An approved confidential application can supply an optional `space_name` with
the verified user's `access_token` when posting the workspace bootstrap form
to `/oauth/workspaces/bootstrap`. A request with `space_name` returns the
stored Space name. Replaying the same workspace receipt preserves that name.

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

## Accept a Space invitation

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

## Find and install an application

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
assignment rights and any overlapping installation under lock. Omitting the header
installs the latest published manifest, which may have changed since review.

## Review permissions added to an installed application

Read `GET /v1/spaces/{id}/installations` with `auth.members:read`. Each installation
shows its `approved_permissions` and the complete `approvable_permissions` added by
the published manifest. An empty array means there is nothing to review. Unpublished
proposals never appear in this list or affect its `manifest_etag`.

Show the administrator both lists, the target Space and the installation scope. On
confirmation, send an empty `PUT /v1/spaces/{id}/installations/{ins_id}/approvals`
with `If-Match` set to that installation's `manifest_etag`, including its double quotes.
EvenRel rechecks management and assignment rights in the transaction. On HTTP 412,
reload and ask the administrator to review the updated permissions. Use a new
idempotency key for a new decision. Omitting the header approves the current
published manifest without checking its version.

## Issue application API keys

In a publisher session with `auth.applications:manage`, complete request-bound
step-up for `applications.keys.create`. Call `POST /v1/applications/{app_id}/api-keys`
without the `Idempotency-Key` header. Limit grants to the actions the backend needs.

An absent or empty `restrict_to` includes all eligible current
and future installations. Each entry needs a `space_id` and an explicit
`include_descendants` flag. Only a `space_tree` installation permits `true`.
Coverage follows the named installation root. Removing the tree and installing
the application separately in a child requires a key that covers the new root.

Store the one-time secret in a backend secret manager. If the result is uncertain,
check `GET /v1/applications/{app_id}/api-keys` and the audit log before acting.
Revocation invalidates the current secret and all versions in the 24-hour grace period.

## Keep one-time credentials out of retries

Disable automatic retries and omit `Idempotency-Key` when creating or rotating
an Agent key or SCIM directory token, starting TOTP enrollment, generating
backup codes, issuing an application API key, or issuing a confidential OAuth
client secret. Even an empty header returns HTTP 400 before these operations
use the step-up proof or access replay storage. Directory configuration changes
without token rotation still support conditional retries with the same `If-Match`.

If a deployment previously sent `Idempotency-Key` on these operations, review
issuance and rotation records by request metadata without printing response bodies.
Rejecting replay leaves existing database records and backups untouched.
Follow the deployment's credential replacement and data retention procedures for
affected keys.

## Configure account emails for an application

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

These settings apply to the identity deployment. The default display name is EvenRel. For
each message whose URL is unset, mail includes the token for manual entry. A deployment's
OIDC issuer and WebAuthn relying party use their existing configuration.

### Confirm a TOTP authenticator

Account settings can ask users to confirm a new authenticator before enabling it.
Complete step-up for `me.factors.create` with `{ "kind": "totp", "name": "…" }`.
Post that name to `/v1/me/factors/totp/setup` to receive the one-time setup key
and its five-minute setup identifier. Submit the identifier and an authenticator
code to `/v1/me/factors/totp/confirm` in the same session. A user can return to
account settings later and start again if they close the setup screen.

## Application backends

Verify the signed application access token against the configured issuer.
Before acting on a resource, ask `POST /server/v1/authz/check` for a current
decision using a server-side key and installation with `auth.authz:check`.
Proceed only on an explicit allow. Stop on a denial, invalid token, redirect,
timeout or other error. Keep application keys out of browser code.

Choose the SDK for your backend. Each repository documents how to install from
source. To reproduce the exact combination tested with this checkout, run
`git submodule update --init -- sdk/go sdk/js sdk/python` in the EvenRel
repository, then `make sdk-contract-check` to compare all three Server API
snapshots. This step is only needed for cross-repository checks.

The [Python SDK](https://github.com/evenrel/evenrel-py) offers synchronous and asynchronous
clients for application access token verification, single checks and batch
checks. Install the `evenrel` package in your application's virtual environment.

The [JavaScript and TypeScript SDK](https://github.com/evenrel/evenrel.js) supports application
access token verification and live single and batch checks on Node and Bun.
Keep `@evenrel/sdk` and its API key on the trusted application server.

The [Go SDK](https://github.com/evenrel/go-evenrel) verifies application access tokens
against a configured issuer and makes single or batch authorization checks
against the server listener. Its optional [MCP wrapper](https://github.com/evenrel/go-evenrel#protect-an-mcp-tool)
checks Agent permission before running a tool and requests human approval
when the action requires it. Import `github.com/evenrel/go-evenrel` as
`evenrel` and reuse a client for its signing-key cache.

### Preview a policy change

Use `POST /server/v1/authz/simulate` to preview a policy change for one
Member, action and resource in the same Space. Supply the subject, action,
resource including `space_id`, and 1–32 ordered `changes` from the
[Server API](../openapi/server.json). Both the application key and installation
need Space-level `auth.authz:explain`. Referencing an existing role or grant
also requires `auth.grants:assign`. The preview runs in a read-only snapshot
and leaves approvals available. Only a fresh `authz.check` can authorize execution.

## Verify a checkout

Run `evenrel verify --json` to check the binary's route declarations offline.
The report lists the total `routes` and counts by `planes`. Exit status 0
means each listener has unique operations with matching handlers. Registration
or validation errors return `VALIDATION_FAILED` and exit status 1. The command
opens no listeners or database connections. This check reports
`scope=route_declarations` and `integration=not_checked`. Live authorization,
token validity and browser builds require separate checks.

### Check application reads

For the [Invoice SaaS example](../examples/invoice-saas/README.md#verify-reads-and-audits),
use `evenrel verify invoice-read --json` with trusted origins, two invoices
and short-lived tokens on standard input. This performs HTTP reads and checks
their audit entries.

### Match a denial to its audit event

This command checks an HTTP or Go SDK denial without replaying the request.

```sh
evenrel verify authz-denial --json --principal-origin "$PRINCIPAL_ORIGIN" --space-id "$SPACE_ID"
```

Pipe one JSON object to standard input with a short-lived `audit_token` authorized
for the target Space, `application_id`, resolved `member_id`, `action`, `resource`
and the original `decision` object. Use the HTTP response's `data` or the SDK's
serialized decision. Include `request_id` when available. The command checks
one matching denial, its policy version and the recorded owner chain using a
single GET. The audit does not identify the caller's SDK or prove an allow.

### Check a browser build for exposed keys

After building a browser client, check for plaintext EvenRel application
keys in its output and the local Git index and tracked files. For example, run this
command in the EvenRel checkout after building hosted sign-in.

```sh
evenrel verify app-keys --json --repository . --client-dist web/dist/hosted --submodule sdk/go --submodule sdk/js --submodule sdk/python
```

Use a trusted repository root and a relative build directory inside it. This
command rejects submodules by default. For a repository that uses them, list
each first-level path with `--submodule`. Each checkout must match the commit
in the parent index, with no staged differences or nested submodules. The
check scans each index and its tracked files without fetching anything. This
read-only check needs Git 2.45 or later. It disables lazy fetching and prints
neither filenames nor key material. A match or incomplete check exits with
status 1. Remove any exposed key, rotate it and rebuild. The check excludes
Git history, untracked files outside the build, and encoded or split secrets.
