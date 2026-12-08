-- +goose Up

-- The empty key preserves the default receipt for each application and user.
ALTER TABLE oidc_workspace_bootstraps
    ADD COLUMN workspace_key text NOT NULL DEFAULT ''
        CONSTRAINT oidc_workspace_bootstraps_workspace_key_check
        CHECK (workspace_key = '' OR workspace_key ~ '^[a-f0-9]{32}$'),
    DROP CONSTRAINT oidc_workspace_bootstraps_pkey,
    ADD PRIMARY KEY (application_id, user_id, workspace_key);

-- +goose Down
-- Forward-only migrations: add a compensating migration if rollback is required.
