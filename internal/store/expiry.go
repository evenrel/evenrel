package store

import (
	"context"
	"errors"
)

// ExpireTemporaryData runs independently of request traffic. Every query owns
// its expiry predicate and commits a bounded batch before releasing its locks.
func (s *Store) ExpireTemporaryData(ctx context.Context) error {
	if err := CheckMigrationVersion(ctx, s.Pool); err != nil {
		return err
	}
	q := s.Queries()
	var failures error
	for _, expire := range []func(context.Context) (int64, error){
		q.DeleteExpiredTOTPEnrollments,
		q.DeleteExpiredPasskeyChallenges,
		q.ExpirePluginChallenges,
		q.DeleteExpiredPasswordResetTokens,
		q.DeleteExpiredEmailVerificationTokens,
		q.DeleteExpiredIdempotencyKeys,
		q.PruneRateLimitBuckets,
	} {
		for range 10 {
			count, err := expire(ctx)
			if err != nil {
				failures = errors.Join(failures, err)
				break
			}
			if count < 1000 {
				break
			}
		}
	}
	return failures
}
