# EvenRel authentication plugins

Publish an authentication method as a signed JSON file. The same public
contract applies to every publisher. EvenRel handles the browser flow,
credentials, identity binding, MFA and session issuance. A plugin supplies
data only and cannot run code or add routes.

Use [the example](example.json) or create it with the CLI. Use the
[JSON Schema](manifest.schema.json) for editor support. The Go parser
checks the complete contract, including duplicate fields, endpoint
canonicalization and the exact allowed host set.

```sh
evenrel plugin init
evenrel plugin validate plugin.json --json
```

The example uses reserved example domains. Replace its metadata, endpoints
and permissions with those documented by the provider before use.

## Choose one profile

Both profiles require a confidential client with `client_secret_post`, an
authorization code flow, PKCE S256 and a bearer token. Providers that cannot
meet these requirements need a separately reviewed protocol profile. The
host does not retry with weaker authentication.

| Field | `oidc` | `oauth2` |
| --- | --- | --- |
| `subject_field` | `sub`, a nonempty opaque ASCII string | `id`, a positive JSON integer up to 64 bits |
| Required endpoints | `issuer` and `jwks_uri` | `user_endpoint` |
| Scopes | Include `openid` | Exclude `openid` |
| Identity evidence | RS256 ID token, exact issuer, sole client audience, matching authorized party if present, validity and nonce | Authenticated user profile fetched with the token from the bound code exchange |
| Optional profile | ID token `name`, `email` and `email_verified` | `name` and a verified primary address from `emails_endpoint` |

The optional email endpoint returns a JSON array of objects with
`email`, `primary` and `verified` fields. An absent address is valid.
A display name or email never identifies a User. Do not infer account
ownership or silently link accounts by matching these fields.

Use `api_version` **evenrel.plugin.v1**, `capability`
**evenrel.user.authentication.v1**, a stable `id`, a human-readable
`name` and a numeric `major.minor.patch` version. Use an explicit scope
list with only the required permissions. Include `authorization_endpoint`,
`token_endpoint` and `pkce` **S256**. List exactly the provider hostnames
in `allowed_hosts`, including the issuer host. Keep all URLs distinct,
canonical and HTTPS with lowercase DNS names, no port, query, fragment,
userinfo, escapes or dot segments. The server connects directly to vetted
public addresses on port 443 with TLS verification. Redirects are refused.
The exchange has a 15 second deadline and a 256 KiB limit per HTTP response.

## Sign and verify

The v1 artifact consists of the exact UTF-8 bytes of `plugin.json` (up to
16 KiB) and a detached Ed25519 signature. Keep line endings fixed. Distribute
the public key through an independently authenticated channel.

Create a publisher key once, in a private directory outside the repository.
For the commands below set `KEY_DIR` to that directory. Unix seed files
must be owner-only. On Windows grant access only to the publisher account
on the containing directory. Key material is unencrypted at rest. Use a
protected signing environment and retain secure backups.

```sh
evenrel plugin keygen --private-key "$KEY_DIR/publisher.seed" --public-key publisher.pub
evenrel plugin sign plugin.json --private-key "$KEY_DIR/publisher.seed" --signature plugin.sig
evenrel plugin verify plugin.json --public-key publisher.pub --signature plugin.sig --json
```

Output files must be new. The public key and detached signature are each
one line of standard padded Base64 over 32 and 64 bytes respectively.
The private file contains `ed25519-seed:` followed by a Base64-encoded
32-byte seed. Never distribute it. The CLI reports the SHA-256 fingerprint
of the raw public key. The trust digest covers all parsed fields except
`version`, in Go struct order, including the order of lists. Use
`Manifest.TrustDigest()` or the CLI to reproduce it.

Go consumers import `github.com/evenrel/evenrel/plugin`. Call
`plugin.Parse(raw)`, `plugin.Sign(raw, key)` and
`plugin.Verify(raw, trustedPublicKey, signature)` with binary key and
signature arguments. `plugin.Example()` returns a fresh template.
Never execute content merely because its signature is valid.

## Identity and installation

Review the fingerprint, permission scope, hosts, endpoint roles and claim
mapping before approving the trust digest. Configure the client ID and
secret on the instance. Give each identity source a distinct callback URL
and register it exactly at the provider. Enable the source only after
configuration. Keep a tested, independent Operator recovery method.

Use an Operator session with `ops:plugins:authentication` on the operations
origin. Feed a single JSON object from a secure credential source to each
command on standard input. Include `access_token`, a fresh `mfa_code` for
each change, and `client_secret` only for installation or rotation. Do not
put secrets on command lines. Use the independently approved fingerprint
and trust digest. For EvenRel hosted sign-in, use the hosted origin plus
`/oidc/providers` as the callback base, without a trailing slash.

```sh
evenrel plugin install --ops-url "$OPS_ORIGIN" --manifest plugin.json \
  --signature plugin.sig --public-key publisher.pub \
  --publisher-fingerprint "$FINGERPRINT" --trust-digest "$TRUST_DIGEST" \
  --client-id "$CLIENT_ID" --callback-base "$HOSTED_ORIGIN/oidc/providers"
```

Installations start disabled. Copy `redirect_uri` from the result to the
provider, then use the returned `id` and `revision` to enable the source.
Leave `--trust-email` off unless the provider is authoritative for
addresses used for registration and invitations.

```sh
evenrel plugin enable --ops-url "$OPS_ORIGIN" --id "$ID" --revision "$REVISION"
evenrel plugin list --ops-url "$OPS_ORIGIN"
```

Refresh the revision after each change. The same CLI provides `disable`,
`rotate-secret`, `upgrade`, `rollback`, `uninstall` and `revoke-key`.
Before a planned disable or uninstall, check `removal_impact` in the
list and [migrate affected Users](../docs/operations.md#manage-sign-in-plugins).
An emergency key revocation permanently blocks every version signed by that key,
even when a User cannot sign in another way.
Inspect each operation with `--help` and the [operations API](../openapi/ops.json).

The host binds a fresh state, PKCE verifier and OIDC nonce to a browser,
source, callback, purpose and configuration revision. Consume that state
once before calling `Manifest.Exchange`. Enforce a unique
`(identity_source_id, subject)` binding. Pairwise subjects may differ for
clients under a single issuer. A new client ID, publisher or trust digest
requires a separate approval and identity source. For a same-name replacement,
verify a different sign-in method before switching installations. Rotate the
client secret or upgrade a trusted release in place to retain existing bindings.
Revoking a compromised publisher key permanently revokes its active sources
and their sessions.

See [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
and [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html).
