package operator

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/requestinfo"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Recover is a deployment-host command. It cannot create an operator or
// reactivate a suspended account. No HTTP handler may invoke this operation.
func (s *Service) Recover(ctx context.Context, userID string) (secret.String, error) {
	if !ids.UserID(userID).Valid() || len(userID) > 128 || strings.ContainsAny(userID, "\x00\r\n\t ") {
		return "", apierr.New("VALIDATION_FAILED", "a valid operator user ID is required")
	}
	const action = "ops.operator.recover"
	ctx = requestinfo.With(ctx, requestinfo.Info{Plane: "ops"})
	var enrollment secret.String
	err := s.Store.InTx(ctx, func(q *db.Queries) error {
		// A sign-in takes a shared identity lock before issuing its session.
		// Existing requests lock the session first. NOWAIT avoids waiting on
		// an in-flight request that is itself waiting for this identity.
		user, err := q.LockOperatorForRecovery(ctx, db.LockOperatorForRecoveryParams{UserID: userID})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("NOT_FOUND", "the user is not an existing operator")
		}
		if err != nil {
			return err
		}
		if user.DisabledAt.Valid || user.Status != "active" || user.PasswordResetRequiredAt.Valid {
			return apierr.New("CONFLICT", "resolve account suspension or a required password reset before operator recovery")
		}
		revoked, err := q.RevokeOperatorSessionsForUser(ctx, db.RevokeOperatorSessionsForUserParams{UserID: userID})
		if err != nil {
			return err
		}
		if err := q.RestoreOperator(ctx, db.RestoreOperatorParams{UserID: userID}); err != nil {
			return err
		}
		factors, err := q.LockTOTPFactors(ctx, db.LockTOTPFactorsParams{UserID: userID})
		if err != nil {
			return err
		}
		for _, f := range factors {
			if err := q.DeleteFactor(ctx, db.DeleteFactorParams{UserID: userID, ID: f.ID}); err != nil {
				return err
			}
		}
		fresh, err := s.Factors.BeginTOTPTx(ctx, q, userID, user.Email)
		if err != nil {
			return err
		}
		enrollment = fresh.Secret
		return audit.WriteWithMetadata(ctx, q, "deployment_host", "", action, userID, "success", map[string]string{
			"source": "cli", "priority": "high", "revoked_sessions": strconv.FormatInt(revoked, 10),
			"replaced_totp_factors": strconv.Itoa(len(factors)),
		})
	})
	if err == nil {
		return enrollment, nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		err = apierr.New("CONFLICT", "an operator request is in progress; retry recovery after it finishes")
	}
	var public *apierr.Error
	if !errors.As(err, &public) {
		return "", apierr.New("UNAVAILABLE", "check the database and recovery audit before retrying")
	}
	if auditErr := s.Store.InTx(ctx, func(q *db.Queries) error {
		return audit.WriteWithMetadata(ctx, q, "deployment_host", "", action, userID, "failure", map[string]string{
			"source": "cli", "priority": "high", "error_code": public.Code,
		})
	}); auditErr != nil {
		return "", apierr.New("UNAVAILABLE", "operator recovery audit is unavailable")
	}
	return "", public
}
