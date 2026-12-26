-- name: CreateFactor :one
INSERT INTO factors (id, user_id, kind, name, secret_ciphertext, credential_id, public_key, counter) VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(kind), sqlc.arg(name), sqlc.narg(secret_ciphertext), sqlc.narg(credential_id), sqlc.narg(public_key), COALESCE(sqlc.narg(counter), 0)) RETURNING id, user_id, kind, name, secret_ciphertext, credential_id, public_key, counter, created_at, last_used_at;

-- name: DeleteBackupCodes :exec
DELETE FROM factors WHERE user_id = sqlc.arg(user_id) AND kind = 'backup_code';

-- name: LockFactorForUser :one
SELECT * FROM factors
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id)
FOR UPDATE;

-- name: DeleteFactor :exec
DELETE FROM factors
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id);

-- name: InvalidatePasswordStepUpForUser :exec
UPDATE sessions
SET step_up_operation = NULL, step_up_digest = NULL, step_up_method = NULL, step_up_expires_at = NULL
WHERE user_id = sqlc.arg(user_id) AND step_up_method IN ('password', 'external');

-- name: CreateBackupCode :one
INSERT INTO factors (id, user_id, kind, name, secret_hash)
VALUES (sqlc.arg(id), sqlc.arg(user_id), 'backup_code', sqlc.arg(name), sqlc.arg(secret_hash))
RETURNING id, user_id, kind, name, secret_ciphertext, secret_hash, credential_id, public_key, counter, created_at, last_used_at;

-- name: GetUnusedBackupCodeByHash :one
SELECT id, user_id, kind, name, secret_ciphertext, secret_hash, credential_id, public_key, counter, created_at, last_used_at
FROM factors
WHERE user_id = sqlc.arg(user_id)
  AND kind = 'backup_code'
  AND secret_hash = sqlc.arg(secret_hash)
  AND last_used_at IS NULL
FOR UPDATE;

-- name: ConsumeBackupCode :exec
UPDATE factors SET last_used_at = now()
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND kind = 'backup_code' AND last_used_at IS NULL;

-- name: ListFactors :many
SELECT id, user_id, kind, name, secret_ciphertext, credential_id, public_key, counter, created_at, last_used_at FROM factors WHERE user_id = sqlc.arg(user_id) ORDER BY created_at;

-- name: TouchFactor :exec
UPDATE factors SET last_used_at = now(), counter = COALESCE(sqlc.narg(counter), counter) WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id);

-- name: LockTOTPFactors :many
SELECT * FROM factors WHERE user_id = sqlc.arg(user_id) AND kind = 'totp' ORDER BY id FOR UPDATE;

-- name: ConsumeTOTPStep :one
UPDATE factors SET counter = sqlc.arg(step)::bigint, last_used_at = now()
WHERE id = sqlc.arg(id) AND counter < sqlc.arg(step)::bigint RETURNING id;

-- name: PutTOTPEnrollment :one
INSERT INTO totp_enrollments (user_id, id, session_id, name, secret_ciphertext, expires_at)
VALUES (sqlc.arg(user_id), sqlc.arg(id), sqlc.arg(session_id), sqlc.arg(name),
        sqlc.arg(secret_ciphertext), clock_timestamp() + interval '5 minutes')
ON CONFLICT (user_id) DO UPDATE
SET id = EXCLUDED.id,
    session_id = EXCLUDED.session_id,
    name = EXCLUDED.name,
    secret_ciphertext = EXCLUDED.secret_ciphertext,
    expires_at = EXCLUDED.expires_at
RETURNING expires_at;

-- name: GetCurrentTOTPEnrollment :one
SELECT name, secret_ciphertext FROM totp_enrollments
WHERE user_id = sqlc.arg(user_id) AND id = sqlc.arg(id) AND session_id = sqlc.arg(session_id)
  AND expires_at > clock_timestamp();

-- name: ConfirmTOTPEnrollment :execrows
UPDATE totp_enrollments SET secret_ciphertext = NULL
WHERE totp_enrollments.user_id = sqlc.arg(user_id) AND totp_enrollments.expires_at > clock_timestamp()
  AND EXISTS (
      SELECT 1 FROM sessions
      WHERE sessions.id = totp_enrollments.session_id
        AND revoked_at IS NULL AND sessions.expires_at > clock_timestamp()
  );

-- name: DeleteTOTPEnrollment :exec
DELETE FROM totp_enrollments WHERE user_id = sqlc.arg(user_id);

-- name: DeleteExpiredTOTPEnrollments :execrows
DELETE FROM totp_enrollments WHERE id IN (
    SELECT id FROM totp_enrollments WHERE expires_at <= statement_timestamp()
    LIMIT 1000 FOR UPDATE SKIP LOCKED
);

-- name: DeleteExpiredPasskeyChallenges :execrows
DELETE FROM passkey_challenges WHERE id IN (
    SELECT id FROM passkey_challenges WHERE expires_at <= statement_timestamp()
    LIMIT 1000 FOR UPDATE SKIP LOCKED
);

-- name: CreatePasskeyChallenge :exec
INSERT INTO passkey_challenges (id, user_id, session_id, name, session_data, expires_at)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(session_id), sqlc.arg(name), sqlc.arg(session_data), sqlc.arg(expires_at));

-- name: LockPasskeyChallenge :one
SELECT id, user_id, session_id, name, session_data, expires_at, consumed_at, created_at
FROM passkey_challenges WHERE id = sqlc.arg(id) FOR UPDATE;

-- name: ConsumePasskeyChallenge :exec
UPDATE passkey_challenges SET consumed_at = now()
WHERE id = sqlc.arg(id) AND consumed_at IS NULL AND expires_at > now();

-- name: ListPasskeysForUser :many
SELECT id, user_id, kind, name, secret_ciphertext, credential_id, public_key, counter, created_at, last_used_at
FROM factors WHERE user_id = sqlc.arg(user_id) AND kind = 'webauthn' ORDER BY id;

-- name: UpdatePasskeyAfterLogin :execrows
UPDATE factors SET secret_ciphertext = sqlc.arg(secret_ciphertext),
    counter = sqlc.arg(counter), last_used_at = now()
WHERE credential_id = sqlc.arg(credential_id) AND user_id = sqlc.arg(user_id) AND kind = 'webauthn';
