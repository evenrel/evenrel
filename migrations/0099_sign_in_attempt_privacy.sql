-- +goose Up

-- Include consumed and locked attempts. Once scrubbed, rows leave this index.
-- The original active-attempt index only covers unfinished challenges.
CREATE INDEX sign_in_attempts_pending_scrub_idx ON sign_in_attempts (expires_at, id)
WHERE user_id IS NOT NULL OR email_normalized <> '' OR ip IS NOT NULL
   OR user_agent IS NOT NULL OR target_space_id IS NOT NULL OR passkey_session <> '{}'::jsonb;

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
