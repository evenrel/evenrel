-- name: CreatePasswordlessUser :one
INSERT INTO users (id, email, email_normalized, email_verified_at, display_name, status)
VALUES (sqlc.arg(id), NULLIF(sqlc.arg(email)::text, ''), NULLIF(sqlc.arg(email)::text, ''),
        CASE WHEN sqlc.arg(email)::text <> '' THEN now() END, sqlc.arg(display_name), 'active')
RETURNING id, created_at;

-- name: IsManagedUser :one
SELECT (EXISTS (SELECT 1 FROM directory_users d WHERE d.user_id = sqlc.arg(user_id))
    OR EXISTS (SELECT 1 FROM external_identities i WHERE i.user_id = sqlc.arg(user_id)))::boolean AS managed;

-- name: FindUserExternalIdentity :one
SELECT user_id FROM user_external_identities
WHERE identity_source_id = sqlc.arg(source_id)::uuid AND subject = sqlc.arg(subject);

-- name: CreateUserExternalIdentity :exec
INSERT INTO user_external_identities (identity_source_id, subject, user_id)
VALUES (sqlc.arg(source_id)::uuid, sqlc.arg(subject), sqlc.arg(user_id));

-- name: ListUserExternalSources :many
SELECT identity_source_id, created_at
FROM user_external_identities WHERE user_id = sqlc.arg(user_id)
ORDER BY created_at, identity_source_id;

-- name: DeleteUserExternalIdentity :execrows
DELETE FROM user_external_identities
WHERE user_id = sqlc.arg(user_id) AND identity_source_id = sqlc.arg(source_id)::uuid;

-- name: RevokeUserExternalAttempts :exec
UPDATE sign_in_attempts SET consumed_at = now()
WHERE user_id = sqlc.arg(user_id) AND external_source_id = sqlc.arg(source_id)::uuid AND consumed_at IS NULL;

-- name: RevokeUserExternalSessions :exec
WITH revoked AS (
    UPDATE sessions SET revoked_at = now()
    WHERE user_id = sqlc.arg(user_id) AND external_source_id = sqlc.arg(source_id)::uuid AND revoked_at IS NULL
    RETURNING id
)
UPDATE refresh_tokens SET revoked_at = now()
WHERE session_id IN (SELECT id FROM revoked) AND revoked_at IS NULL;

-- name: CreateExternalSignInAttempt :one
INSERT INTO sign_in_attempts (
    id, user_id, email_normalized, ip, user_agent, expires_at, target_space_id,
    method, external_source_id, external_version
)
VALUES (
    sqlc.arg(id), sqlc.arg(user_id)::text, sqlc.arg(email_normalized), sqlc.narg(ip), sqlc.narg(user_agent),
    sqlc.arg(expires_at), sqlc.narg(target_space_id), 'external', sqlc.arg(source_id)::uuid, sqlc.arg(version)::bigint
)
RETURNING *;
