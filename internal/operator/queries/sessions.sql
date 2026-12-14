-- name: CreateOperatorSession :one
INSERT INTO operator_sessions (id, user_id, token_hash, expires_at, idle_expires_at, access_expires_at, assurance_level, ip, user_agent)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(token_hash), sqlc.arg(expires_at), sqlc.arg(idle_expires_at), sqlc.arg(access_expires_at), 2, sqlc.narg(ip), sqlc.narg(user_agent))
RETURNING *;

-- name: LockOperatorSession :one
SELECT s.* FROM operator_sessions s
WHERE s.token_hash = sqlc.arg(token_hash) AND s.revoked_at IS NULL
  AND s.expires_at > clock_timestamp() AND s.idle_expires_at > clock_timestamp() AND s.access_expires_at > clock_timestamp()
FOR UPDATE;

-- name: OperatorSessionIsCurrent :one
SELECT EXISTS (
    SELECT 1 FROM operator_sessions
    WHERE id = sqlc.arg(id) AND revoked_at IS NULL
      AND expires_at > clock_timestamp() AND idle_expires_at > clock_timestamp() AND access_expires_at > clock_timestamp()
);

-- name: TouchOperatorSession :one
UPDATE operator_sessions
SET last_seen_at = clock_timestamp(), idle_expires_at = LEAST(expires_at, clock_timestamp() + interval '30 minutes')
WHERE id = sqlc.arg(id) AND revoked_at IS NULL
  AND expires_at > clock_timestamp() AND idle_expires_at > clock_timestamp() AND access_expires_at > clock_timestamp()
RETURNING id;

-- name: StepUpOperatorSession :one
UPDATE operator_sessions
SET step_up_operation = sqlc.arg(operation), step_up_digest = sqlc.arg(digest), step_up_expires_at = now() + interval '5 minutes'
WHERE id = sqlc.arg(id) AND revoked_at IS NULL AND expires_at > now() AND idle_expires_at > now() AND access_expires_at > now()
RETURNING *;

-- name: ConsumeOperatorStepUp :one
UPDATE operator_sessions SET step_up_operation = NULL, step_up_digest = NULL, step_up_expires_at = NULL
WHERE id = sqlc.arg(id) AND step_up_operation = sqlc.arg(operation) AND step_up_digest = sqlc.arg(digest)
  AND step_up_expires_at > clock_timestamp() AND revoked_at IS NULL
  AND expires_at > clock_timestamp() AND idle_expires_at > clock_timestamp() AND access_expires_at > clock_timestamp()
RETURNING id;

-- name: RevokeOperatorSession :exec
UPDATE operator_sessions SET revoked_at = COALESCE(revoked_at, now()) WHERE id = sqlc.arg(id);

-- name: LockOperatorForRecovery :one
SELECT COALESCE(u.email, '')::text AS email, u.status, u.disabled_at, u.password_reset_required_at
FROM operators o JOIN users u ON u.id = o.user_id
WHERE o.user_id = sqlc.arg(user_id) AND u.password_hash IS NOT NULL
FOR UPDATE OF o, u NOWAIT;

-- name: RevokeOperatorSessionsForUser :execrows
WITH locked_sessions AS (
    SELECT s.id FROM operator_sessions s
    WHERE s.user_id = sqlc.arg(user_id) AND s.revoked_at IS NULL
    FOR UPDATE NOWAIT
)
UPDATE operator_sessions
SET revoked_at = clock_timestamp(), step_up_operation = NULL, step_up_digest = NULL, step_up_expires_at = NULL
WHERE operator_sessions.id IN (SELECT locked_sessions.id FROM locked_sessions);

-- name: RestoreOperator :exec
UPDATE operators SET active = true, capabilities = '["*"]'::jsonb, last_step_up_at = NULL
WHERE user_id = sqlc.arg(user_id);
