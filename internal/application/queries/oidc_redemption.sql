-- name: GetOIDCCodeSession :one
SELECT c.id, c.user_id, c.session_id, s.member_id
FROM oidc_login_codes c
JOIN sessions s ON s.id = c.session_id AND s.user_id = c.user_id
WHERE c.application_id = sqlc.arg(application_id) AND c.code_hash = sqlc.arg(code_hash)
  AND c.redirect_uri = sqlc.arg(redirect_uri) AND c.consumed_at IS NULL
  AND c.expires_at > statement_timestamp();

-- name: ConsumeOIDCLoginCode :one
UPDATE oidc_login_codes c SET consumed_at = statement_timestamp()
FROM applications a, oidc_login_requests r,
    oidc_active_login_sessions s JOIN oidc_session_authentication_evidence source ON source.session_id = s.session_id
WHERE c.id = sqlc.arg(code_id) AND c.consumed_at IS NULL AND c.expires_at > statement_timestamp()
  AND c.code_challenge = sqlc.arg(code_challenge)
  AND a.id = c.application_id AND a.human_oidc_enabled AND a.status = 'active'
  AND (a.visibility <> 'public' OR a.review_status = 'approved')
  AND c.application_generation = a.human_oidc_generation
  AND r.id = c.request_id AND (r.max_authentication_age IS NULL OR source.authentication_time IS NOT NULL)
  AND s.session_id = c.session_id AND s.user_id = c.user_id
RETURNING c.id, c.user_id, c.nonce, c.scope, c.expires_at, s.expires_at::timestamptz AS session_expires_at,
  source.authentication_time;

-- name: CreateOIDCUserInfoToken :exec
INSERT INTO oidc_userinfo_tokens (code_id, token_hash, expires_at)
VALUES (sqlc.arg(code_id), sqlc.arg(token_hash), sqlc.arg(expires_at));

-- name: GetOIDCUserInfo :one
SELECT c.user_id, c.scope, COALESCE(s.email, '')::text AS email, s.email_verified_at, s.display_name, s.avatar_url
FROM oidc_userinfo_tokens t
JOIN oidc_login_codes c ON c.id = t.code_id
JOIN applications a ON a.id = c.application_id AND a.human_oidc_generation = c.application_generation
JOIN oidc_active_login_sessions s ON s.session_id = c.session_id AND s.user_id = c.user_id
WHERE t.token_hash = sqlc.arg(token_hash) AND t.expires_at > statement_timestamp()
  AND a.human_oidc_enabled AND a.status = 'active'
  AND (a.visibility <> 'public' OR a.review_status = 'approved');

-- name: GetOIDCUserInfoApplication :one
SELECT c.application_id FROM oidc_userinfo_tokens t JOIN oidc_login_codes c ON c.id = t.code_id
WHERE t.token_hash = sqlc.arg(token_hash);

-- name: RevokeOIDCUserInfoForApplication :exec
DELETE FROM oidc_userinfo_tokens t USING oidc_login_codes c
WHERE t.code_id = c.id AND c.application_id = sqlc.arg(application_id) AND t.token_hash = sqlc.arg(token_hash);

-- name: GetWorkspaceBootstrapSession :one
SELECT c.user_id, c.session_id, s.member_id
FROM oidc_userinfo_tokens t
JOIN oidc_login_codes c ON c.id = t.code_id
JOIN sessions s ON s.id = c.session_id AND s.user_id = c.user_id
WHERE t.token_hash = sqlc.arg(token_hash) AND c.application_id = sqlc.arg(application_id);

-- name: LockWorkspaceBootstrapToken :one
SELECT c.user_id, c.scope, s.email_verified_at
FROM oidc_userinfo_tokens t
JOIN oidc_login_codes c ON c.id = t.code_id
JOIN applications a ON a.id = c.application_id AND a.human_oidc_generation = c.application_generation
JOIN oidc_active_login_sessions s ON s.session_id = c.session_id AND s.user_id = c.user_id
WHERE t.token_hash = sqlc.arg(token_hash) AND c.application_id = sqlc.arg(application_id)
  AND t.expires_at > statement_timestamp() AND a.human_oidc_enabled AND a.status = 'active'
  AND a.visibility = 'public' AND a.review_status = 'approved'
FOR SHARE OF t;

-- name: GetWorkspaceBootstrap :one
SELECT b.space_id, b.member_id, EXISTS (
    SELECT 1 FROM spaces s
    JOIN members m ON m.space_id = s.id AND m.id = b.member_id AND m.status = 'active' AND m.type = 'human'
    JOIN user_members um ON um.member_id = m.id AND um.user_id = b.user_id
    JOIN application_installations i ON i.space_id = s.id AND i.id = b.installation_id
      AND i.application_id = b.application_id AND i.status = 'active'
    WHERE s.id = b.space_id AND s.status = 'active'
      AND um.status = 'active' AND um.revoked_at IS NULL
      AND (um.expires_at IS NULL OR um.expires_at > statement_timestamp())
) AS active
FROM oidc_workspace_bootstraps b
WHERE b.application_id = sqlc.arg(application_id) AND b.user_id = sqlc.arg(user_id)
  AND b.workspace_key = sqlc.arg(workspace_key);

-- name: CountAdditionalWorkspaceBootstraps :one
SELECT count(*) FROM oidc_workspace_bootstraps
WHERE application_id = sqlc.arg(application_id) AND user_id = sqlc.arg(user_id) AND workspace_key <> '';

-- name: CreateWorkspaceBootstrap :exec
INSERT INTO oidc_workspace_bootstraps (application_id, user_id, space_id, member_id, installation_id, workspace_key)
VALUES (sqlc.arg(application_id), sqlc.arg(user_id), sqlc.arg(space_id), sqlc.arg(member_id), sqlc.arg(installation_id), sqlc.arg(workspace_key));
