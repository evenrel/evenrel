package store

import (
	"context"
	"time"

	"github.com/evenrel/evenrel/internal/db"
	"github.com/jackc/pgx/v5/pgtype"
)

type RateLimiter struct {
	Store *Store
	Now   func() time.Time
}

// Allow returns the time left in the charged window on denial. A transaction
// can finish after that window closes, so a denied call can have zero delay.
func (r RateLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	start := now().UTC().Truncate(window)
	var count int32
	err := r.Store.InTx(ctx, func(q *db.Queries) error {
		row, e := q.ConsumeRateLimit(ctx, db.ConsumeRateLimitParams{BucketKey: key, WindowStart: pgtype.Timestamptz{Time: start, Valid: true}})
		if e == nil {
			count = row
		}
		return e
	})
	if err != nil {
		return false, 0, err
	}
	if int(count) <= limit {
		return true, 0, nil
	}
	return false, max(0, start.Add(window).Sub(now())), nil
}
