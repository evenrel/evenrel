-- +goose Up

-- A user can exist without any local credentials. The existing UNIQUE
-- constraint still protects every non-null normalized email.
ALTER TABLE users
    ALTER COLUMN email DROP NOT NULL,
    ALTER COLUMN email_normalized DROP NOT NULL,
    ALTER COLUMN password_hash DROP NOT NULL,
    ADD CONSTRAINT users_email_pair CHECK ((email IS NULL) = (email_normalized IS NULL)),
    ADD CONSTRAINT users_email_proofs CHECK (email IS NOT NULL OR
        (password_hash IS NULL AND email_verified_at IS NULL AND password_reset_required_at IS NULL));

-- The immutable source namespace includes the client subject scope.
-- A user may link at most one account from a given source.
CREATE TABLE user_external_identities (
    identity_source_id uuid NOT NULL,
    subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 512),
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (identity_source_id, subject),
    UNIQUE (user_id, identity_source_id)
);

ALTER TABLE sign_in_attempts
    DROP CONSTRAINT sign_in_attempts_method_check,
    ADD COLUMN external_source_id uuid,
    ADD COLUMN external_version bigint,
    ADD CONSTRAINT sign_in_attempts_method_check CHECK (method IN ('password', 'passkey', 'external')),
    ADD CONSTRAINT sign_in_attempts_external_check CHECK (
        (method = 'external') = (external_source_id IS NOT NULL)
        AND (method = 'external') = (external_version IS NOT NULL)
        AND (method <> 'external' OR (password_verified_at IS NULL AND external_version > 0))
    );
CREATE INDEX sign_in_attempts_external_idx ON sign_in_attempts (external_source_id, user_id)
    WHERE external_source_id IS NOT NULL AND consumed_at IS NULL;

ALTER TABLE sessions
    ADD COLUMN external_source_id uuid,
    DROP CONSTRAINT sessions_step_up_method_check,
    ADD CONSTRAINT sessions_step_up_method_check CHECK (step_up_method IN ('totp', 'password', 'external', 'backup_code')),
    ADD CONSTRAINT sessions_external_check CHECK (external_source_id IS NULL OR
        (sso_connection_id IS NULL AND 'federated' = ANY(auth_methods)));
CREATE INDEX sessions_external_idx ON sessions (external_source_id, user_id)
    WHERE external_source_id IS NOT NULL AND revoked_at IS NULL;

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
