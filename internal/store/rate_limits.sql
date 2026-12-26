-- name: ConsumeRateLimit :one
INSERT INTO rate_limit_buckets (bucket_key, window_start, count) VALUES (sqlc.arg(bucket_key), sqlc.arg(window_start), 1) ON CONFLICT (bucket_key, window_start) DO UPDATE SET count = rate_limit_buckets.count + 1 RETURNING count;

-- name: ConsumeRegistrationRateLimit :one
-- Carry the active counter forward once when replacing a legacy email key.
WITH previous AS (
    DELETE FROM rate_limit_buckets AS legacy
    WHERE legacy.bucket_key = sqlc.arg(previous_key) AND legacy.window_start = sqlc.arg(window_start)
    RETURNING legacy.count
)
INSERT INTO rate_limit_buckets (bucket_key, window_start, count)
VALUES (sqlc.arg(bucket_key), sqlc.arg(window_start), 1 + COALESCE((SELECT count FROM previous), 0))
ON CONFLICT (bucket_key, window_start) DO UPDATE
SET count = rate_limit_buckets.count + EXCLUDED.count
RETURNING count;

-- name: PruneRateLimitBuckets :execrows
DELETE FROM rate_limit_buckets WHERE (bucket_key, window_start) IN (
    SELECT bucket_key, window_start FROM rate_limit_buckets
    WHERE window_start <= statement_timestamp() - interval '48 hours'
    LIMIT 1000 FOR UPDATE SKIP LOCKED
);
