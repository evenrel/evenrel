-- +goose Up

-- Receipt IDs survive removal of the associated Space, Member or installation.
CREATE TABLE oidc_workspace_bootstraps (
    application_id text NOT NULL,
    user_id text NOT NULL,
    space_id text NOT NULL UNIQUE,
    member_id text NOT NULL UNIQUE,
    installation_id text NOT NULL UNIQUE,
    PRIMARY KEY (application_id, user_id)
);

GRANT SELECT, INSERT ON oidc_workspace_bootstraps TO plystra_auth_app;
REVOKE UPDATE, DELETE ON oidc_workspace_bootstraps FROM plystra_auth_app;

-- +goose Down
-- Forward-only migrations: add a compensating migration if rollback is required.
