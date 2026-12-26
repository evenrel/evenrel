-- name: CreateSignInAttempt :one
INSERT INTO sign_in_attempts (
    id, user_id, email_normalized, expires_at, target_space_id
)
VALUES (
    sqlc.arg(id), sqlc.narg(user_id), sqlc.arg(email_normalized),
    sqlc.arg(expires_at), sqlc.narg(target_space_id)
)
RETURNING *;

-- name: CreatePasskeySignInAttempt :one
INSERT INTO sign_in_attempts (
    id, user_id, email_normalized, expires_at, method, passkey_session, target_space_id
)
VALUES (
    sqlc.arg(id), sqlc.narg(user_id), sqlc.arg(email_normalized),
    sqlc.arg(expires_at), 'passkey', sqlc.arg(passkey_session), sqlc.narg(target_space_id)
)
RETURNING *;

-- name: LockSignInAttempt :one
SELECT *
FROM sign_in_attempts
WHERE id = sqlc.arg(id)
FOR UPDATE;

-- name: GetSignInAttemptUserHint :one
SELECT user_id FROM sign_in_attempts WHERE id = sqlc.arg(id);

-- name: GetSignInAttemptRateIdentity :one
SELECT COALESCE(NULLIF(email_normalized, ''), user_id, id)::text AS rate_identity
FROM sign_in_attempts
WHERE id = sqlc.arg(id)
  AND expires_at > now()
  AND consumed_at IS NULL
  AND locked_at IS NULL;

-- name: IncrementSignInAttemptFailure :one
UPDATE sign_in_attempts
SET failed_attempts = failed_attempts + 1,
    locked_at = CASE WHEN failed_attempts + 1 >= sqlc.arg(max_failures) THEN now() ELSE locked_at END
WHERE id = sqlc.arg(id)
RETURNING *;

-- name: MarkSignInPasswordVerified :exec
UPDATE sign_in_attempts
SET password_verified_at = now()
WHERE id = sqlc.arg(id) AND password_verified_at IS NULL
  AND consumed_at IS NULL AND locked_at IS NULL AND expires_at > now();

-- name: ConsumeSignInAttempt :exec
UPDATE sign_in_attempts
SET consumed_at = now()
WHERE id = sqlc.arg(id) AND consumed_at IS NULL AND locked_at IS NULL;

-- name: ScrubExpiredSignInAttempts :execrows
WITH expired AS (
    SELECT id FROM sign_in_attempts
    WHERE expires_at <= statement_timestamp()
      AND (user_id IS NOT NULL OR email_normalized <> '' OR ip IS NOT NULL
           OR user_agent IS NOT NULL OR target_space_id IS NOT NULL OR passkey_session <> '{}'::jsonb)
    ORDER BY expires_at, id
    LIMIT 1000 FOR UPDATE SKIP LOCKED
)
UPDATE sign_in_attempts AS a
SET user_id = NULL, email_normalized = '', ip = NULL, user_agent = NULL, target_space_id = NULL,
    passkey_session = CASE WHEN a.method = 'passkey' THEN '{}'::jsonb END
FROM expired WHERE a.id = expired.id;
