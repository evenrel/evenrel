-- +goose Up
-- Publisher revocation is permanent, including releases not currently installed.
CREATE TABLE plugin_publishers (
    public_key bytea PRIMARY KEY CHECK (octet_length(public_key) = 32),
    revoked_at timestamptz
);
CREATE TABLE plugin_releases (
    publisher bytea NOT NULL REFERENCES plugin_publishers(public_key),
    plugin_id text NOT NULL,
    version text NOT NULL,
    manifest bytea NOT NULL CHECK (octet_length(manifest) BETWEEN 1 AND 16384),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (publisher, plugin_id, version)
);
-- An installation of the authentication capability owns one immutable subject
-- namespace. Client, sector, callback or trust changes require a fresh approval.
CREATE TABLE plugin_sources (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    publisher bytea NOT NULL,
    plugin_id text NOT NULL,
    version text NOT NULL,
    display_name text NOT NULL,
    trust_digest text NOT NULL,
    client_id text NOT NULL,
    callback_base text NOT NULL,
    trust_email boolean NOT NULL DEFAULT false,
    encrypted_secret bytea NOT NULL,
    status text NOT NULL DEFAULT 'disabled'
        CHECK (status IN ('enabled','disabled','uninstalled','revoked')),
    revision bigint NOT NULL DEFAULT 1,
    FOREIGN KEY (publisher, plugin_id, version) REFERENCES plugin_releases(publisher, plugin_id, version),
    CHECK (octet_length(encrypted_secret) > 0 OR status IN ('uninstalled','revoked'))
);
CREATE UNIQUE INDEX plugin_sources_enabled_label ON plugin_sources (callback_base, lower(display_name)) WHERE status='enabled';
ALTER TABLE user_external_identities ADD FOREIGN KEY (identity_source_id) REFERENCES plugin_sources(id);
ALTER TABLE sign_in_attempts ADD FOREIGN KEY (external_source_id) REFERENCES plugin_sources(id);
ALTER TABLE sessions ADD FOREIGN KEY (external_source_id) REFERENCES plugin_sources(id);
CREATE TABLE plugin_challenges (
    state_digest bytea PRIMARY KEY CHECK (octet_length(state_digest) = 32),
    source_id uuid NOT NULL REFERENCES plugin_sources(id),
    revision bigint NOT NULL,
    binding_digest bytea NOT NULL,
    payload bytea NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes'
);
CREATE INDEX plugin_challenges_expiry ON plugin_challenges(expires_at);

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
