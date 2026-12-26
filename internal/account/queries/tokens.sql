-- name: CreateEmailVerificationToken :exec
INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at) VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(token_hash), sqlc.arg(expires_at));

-- name: ConsumeEmailVerificationToken :one
UPDATE email_verification_tokens SET consumed_at = clock_timestamp()
WHERE token_hash = sqlc.arg(token_hash) AND consumed_at IS NULL AND expires_at > clock_timestamp() RETURNING user_id;

-- name: GetEmailVerificationTokenUser :one
SELECT user_id FROM email_verification_tokens WHERE token_hash = sqlc.arg(token_hash) AND consumed_at IS NULL AND expires_at > now();

-- name: ExpirePendingEmailVerificationTokens :exec
UPDATE email_verification_tokens SET expires_at = clock_timestamp()
WHERE user_id = sqlc.arg(user_id) AND consumed_at IS NULL AND expires_at > clock_timestamp();

-- name: CreatePasswordResetToken :exec
INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(token_hash), sqlc.arg(expires_at));

-- name: ConsumePasswordResetToken :one
UPDATE password_reset_tokens SET consumed_at = now() WHERE token_hash = sqlc.arg(token_hash) AND consumed_at IS NULL AND expires_at > now() RETURNING user_id;

-- name: GetPasswordResetTokenUser :one
SELECT user_id FROM password_reset_tokens WHERE token_hash = sqlc.arg(token_hash) AND consumed_at IS NULL AND expires_at > now();

-- name: DeleteExpiredEmailVerificationTokens :execrows
DELETE FROM email_verification_tokens WHERE id IN (
    SELECT id FROM email_verification_tokens WHERE expires_at <= statement_timestamp()
    LIMIT 1000 FOR UPDATE SKIP LOCKED
);

-- name: DeleteExpiredPasswordResetTokens :execrows
DELETE FROM password_reset_tokens WHERE id IN (
    SELECT id FROM password_reset_tokens WHERE expires_at <= statement_timestamp()
    LIMIT 1000 FOR UPDATE SKIP LOCKED
);

-- name: CanSetDirectoryPassword :one
-- SCIM permits the existing mailbox-based first password flow. A verified
-- address from a login plugin alone cannot authorize password creation.
SELECT EXISTS (
    SELECT 1 FROM directory_users du
    JOIN directories d ON d.id = du.directory_id
    WHERE du.user_id = sqlc.arg(user_id) AND du.active AND du.deleted_at IS NULL AND d.status = 'active'
);

-- name: CreateOutboxEvent :exec
INSERT INTO outbox_events (id, topic, payload) VALUES (sqlc.arg(id), sqlc.arg(topic), sqlc.arg(payload));
