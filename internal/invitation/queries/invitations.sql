-- name: CreateInvitationToken :one
INSERT INTO invitation_tokens (
    id, space_id, email_normalized, member_id, inviter_member_id, inviter_user_id, token_hash, expires_at
)
VALUES (
    sqlc.arg(id), sqlc.arg(space_id), sqlc.narg(email_normalized),
    sqlc.narg(member_id), sqlc.narg(inviter_member_id), sqlc.narg(inviter_user_id),
    sqlc.arg(token_hash), sqlc.arg(expires_at)
)
RETURNING *;

-- name: ConsumeInvitationToken :one
UPDATE invitation_tokens
SET consumed_at = now()
WHERE token_hash = sqlc.arg(token_hash)
  AND consumed_at IS NULL
  AND expires_at > now()
RETURNING *;

-- name: GetInvitationForRegistration :one
SELECT *
FROM invitation_tokens
WHERE token_hash = sqlc.arg(token_hash) AND consumed_at IS NULL AND expires_at > now()
FOR UPDATE;

-- name: GetInvitationByToken :one
SELECT *
FROM invitation_tokens
WHERE token_hash = sqlc.arg(token_hash) AND consumed_at IS NULL AND expires_at > now();

-- name: CreatePendingInvitationRegistration :exec
INSERT INTO pending_invitation_registrations (user_id, invitation_id)
VALUES (sqlc.arg(user_id), sqlc.arg(invitation_id));

-- name: GetPendingInvitationForUser :one
SELECT invitation_id FROM pending_invitation_registrations
WHERE user_id = sqlc.arg(user_id) FOR UPDATE;

-- name: ConsumeInvitationByID :one
UPDATE invitation_tokens SET consumed_at = now()
WHERE id = sqlc.arg(id) AND consumed_at IS NULL AND expires_at > now()
RETURNING *;

-- name: ListPendingNewMemberInvitationsForUser :many
SELECT i.id, i.space_id, s.name AS space_name, i.expires_at
FROM users u
JOIN invitation_tokens i ON i.email_normalized = u.email_normalized
JOIN spaces s ON s.id = i.space_id
WHERE u.id = sqlc.arg(user_id)
  AND u.status = 'active' AND u.disabled_at IS NULL AND u.email_verified_at IS NOT NULL
  AND i.member_id IS NULL AND i.consumed_at IS NULL AND i.expires_at > now()
  AND s.status = 'active'
ORDER BY i.expires_at, i.id;

-- name: ConsumeNewMemberInvitationByID :one
UPDATE invitation_tokens SET consumed_at = now()
WHERE id = sqlc.arg(id) AND email_normalized = sqlc.arg(email_normalized)
  AND member_id IS NULL AND consumed_at IS NULL AND expires_at > now()
RETURNING *;

-- name: DeletePendingInvitationRegistration :exec
DELETE FROM pending_invitation_registrations WHERE user_id = sqlc.arg(user_id);
