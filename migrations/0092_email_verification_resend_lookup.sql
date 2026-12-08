-- +goose Up
CREATE INDEX email_verification_tokens_pending_user_idx
    ON email_verification_tokens (user_id, expires_at)
    WHERE consumed_at IS NULL;
