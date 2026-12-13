-- +goose Up

CREATE INDEX approval_requests_history_idx
    ON approval_requests (approver_member_id, created_at DESC, id DESC);

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
