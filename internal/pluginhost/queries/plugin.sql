-- name: LockPluginPublisher :one
INSERT INTO plugin_publishers (public_key) VALUES ($1)
ON CONFLICT (public_key) DO UPDATE SET public_key = excluded.public_key
RETURNING *;

-- name: RevokePluginPublisher :exec
UPDATE plugin_publishers SET revoked_at = now() WHERE public_key = $1;

-- name: RevokePublisherSources :many
UPDATE plugin_sources SET status = 'revoked', encrypted_secret = ''::bytea, revision = revision + 1
WHERE publisher = $1 AND status IN ('disabled','enabled') RETURNING id;

-- name: SavePluginRelease :one
INSERT INTO plugin_releases (publisher, plugin_id, version, manifest, signature)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (publisher, plugin_id, version) DO UPDATE SET version = excluded.version
WHERE plugin_releases.manifest = excluded.manifest AND plugin_releases.signature = excluded.signature
RETURNING *;

-- name: InstallPluginSource :one
INSERT INTO plugin_sources (id, publisher, plugin_id, version, display_name, trust_digest, client_id, callback_base, trust_email, encrypted_secret)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *;

-- name: ListPluginSources :many
SELECT * FROM plugin_sources ORDER BY display_name, id;

-- name: GetPluginSource :one
SELECT * FROM plugin_sources WHERE id = $1;

-- name: LockPluginSource :one
SELECT * FROM plugin_sources WHERE id = $1 FOR UPDATE;

-- name: CheckPluginSource :one
SELECT id FROM plugin_sources WHERE id = $1 AND revision = $2 AND status = 'enabled' FOR SHARE;

-- name: GetPluginRelease :one
SELECT * FROM plugin_releases WHERE publisher = $1 AND plugin_id = $2 AND version = $3;

-- name: UpdatePluginSource :one
UPDATE plugin_sources SET version = $2, status = $3, encrypted_secret = $4, revision = revision + 1
WHERE id = $1 RETURNING *;

-- name: RevokePluginSessions :exec
WITH revoked AS (
    UPDATE sessions SET revoked_at = now() WHERE external_source_id = sqlc.arg(source_id)::uuid AND revoked_at IS NULL
    RETURNING id
)
UPDATE refresh_tokens SET revoked_at = now() WHERE session_id IN (SELECT id FROM revoked) AND revoked_at IS NULL;

-- name: CountActiveExternalSources :one
SELECT count(*) FROM user_external_identities i JOIN plugin_sources s ON s.id = i.identity_source_id
WHERE i.user_id = sqlc.arg(user_id) AND s.status = 'enabled'
AND s.callback_base = (SELECT callback_base FROM plugin_sources WHERE id = sqlc.arg(source_id)::uuid);

-- name: ListLoginProviders :many
SELECT s.id, s.display_name, s.trust_email, (i.user_id IS NOT NULL)::boolean AS linked
FROM plugin_sources s LEFT JOIN user_external_identities i
ON s.id = i.identity_source_id AND i.user_id = sqlc.arg(user_id)
WHERE (s.status = 'enabled' AND (sqlc.arg(callback_base)::text = '' OR s.callback_base = sqlc.arg(callback_base)))
    OR i.user_id IS NOT NULL ORDER BY s.display_name, s.id;

-- name: UserHasPassword :one
SELECT (coalesce(password_hash, '') <> '')::boolean AS has_password FROM users WHERE id = $1;

-- name: SavePluginChallenge :exec
INSERT INTO plugin_challenges (state_digest, source_id, revision, binding_digest, payload)
VALUES ($1,$2,$3,$4,$5);

-- name: ConsumePluginChallenge :one
DELETE FROM plugin_challenges WHERE state_digest = $1 AND source_id = $2 AND binding_digest = $3
AND expires_at > clock_timestamp() RETURNING *;

-- name: ExpirePluginChallenges :exec
DELETE FROM plugin_challenges WHERE expires_at < now();
