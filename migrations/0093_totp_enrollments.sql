-- +goose Up

CREATE TABLE totp_enrollments (
    user_id text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    id text NOT NULL UNIQUE CHECK (id LIKE 'fac_%'),
    session_id text NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 100),
    secret_ciphertext bytea,
    expires_at timestamptz NOT NULL
);

CREATE INDEX totp_enrollments_session_idx ON totp_enrollments (session_id);

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
