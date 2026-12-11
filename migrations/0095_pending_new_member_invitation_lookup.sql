-- +goose Up

CREATE INDEX invitation_tokens_pending_new_member_email_idx
    ON invitation_tokens (email_normalized, expires_at)
    WHERE member_id IS NULL AND consumed_at IS NULL;

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
