-- +goose Up
-- The job title belongs to directory provisioning, independent of account identity.
ALTER TABLE directory_users ADD COLUMN scim_title text NOT NULL DEFAULT ''
    CHECK (octet_length(scim_title) <= 256);

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
