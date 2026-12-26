package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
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
		windowStart := pgtype.Timestamptz{Time: start, Valid: true}
		var err error
		if strings.HasPrefix(key, "register:") {
			sum := sha256.Sum256([]byte(key))
			count, err = q.ConsumeRegistrationRateLimit(ctx, db.ConsumeRegistrationRateLimitParams{
				PreviousKey: key, WindowStart: windowStart,
				BucketKey: "registration:" + base64.RawURLEncoding.EncodeToString(sum[:]),
			})
		} else {
			count, err = q.ConsumeRateLimit(ctx, db.ConsumeRateLimitParams{BucketKey: key, WindowStart: windowStart})
		}
		return err
	})
	if err != nil {
		return false, 0, err
	}
	if int(count) <= limit {
		return true, 0, nil
	}
	return false, max(0, start.Add(window).Sub(now())), nil
}
