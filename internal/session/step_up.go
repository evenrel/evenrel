package session

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/config"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/stepup"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// StepUpRequirement is attached to a request context by the interaction plane
// after it has authenticated the request. The business transaction consumes
// the matching, single-use proof before applying its mutation.
type StepUpRequirement = stepup.Requirement

func WithStepUpRequirement(ctx context.Context, requirement StepUpRequirement) context.Context {
	return stepup.WithRequirement(ctx, requirement)
}

func StepUpRequirementFromContext(ctx context.Context) (StepUpRequirement, bool) {
	return stepup.RequirementFromContext(ctx)
}

// StepUp re-authenticates a user with TOTP and binds the result to the
// current access-token session, operation, and canonical request digest.
func (s *Service) StepUp(ctx context.Context, raw, code, operation string, digest []byte) error {
	operation = strings.TrimSpace(operation)
	if operation == "" || len(digest) != sha256.Size {
		return apierr.New("VALIDATION_FAILED", "operation and a canonical request digest are required")
	}
	if s == nil || s.Store == nil || s.Factors == nil {
		return apierr.New("UNAVAILABLE", "step-up authentication is unavailable")
	}
	claims, active, err := s.Introspect(ctx, raw, security.DefaultApplicationAudience)
	if err != nil {
		return err
	}
	if !active {
		return apierr.New("UNAUTHENTICATED", "the access token is invalid")
	}
	if claims.Type != "user" {
		return apierr.New("USER_ACCOUNT_REQUIRED", "step-up requires a user account")
	}
	if claims.SessionID == "" {
		return apierr.New("UNAUTHENTICATED", "the access token has no session")
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		current, err := q.LockSessionForStepUp(ctx, db.LockSessionForStepUpParams{ID: claims.SessionID})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (current.UserID != claims.Subject || current.RevokedAt.Valid || !current.ExpiresAt.Time.After(time.Now().UTC())) {
			return apierr.New("UNAUTHENTICATED", "the access token is invalid")
		}
		if err != nil {
			return err
		}
		method := "totp"
		if operation == "me.factors.create" && len(code) == 12 {
			method = "backup_code"
			err = s.Factors.ConsumeBackupCodeTx(ctx, q, current.UserID, code)
		} else {
			err = s.Factors.VerifyTOTPTxRateLimited(ctx, q, current.UserID, "", code, time.Now().UTC())
		}
		if err != nil {
			if errors.Is(err, factor.ErrInvalidCode) {
				return apierr.New("UNAUTHENTICATED", "the one-time code is invalid")
			}
			return err
		}
		_, err = q.SetSessionStepUp(ctx, db.SetSessionStepUpParams{
			ID: claims.SessionID, Operation: pgtype.Text{String: operation, Valid: true}, Digest: append([]byte(nil), digest...), Method: pgtype.Text{String: method, Valid: true},
		})
		if err != nil {
			return err
		}
		return audit.Write(ctx, q, "user", current.UserID, "auth.session.step_up", claims.SessionID, "success")
	})
}

// StepUpFirstTOTP requires the local password or a fresh external session
// for a user without one. Enrollment invalidates all outstanding first proofs.
func (s *Service) StepUpFirstTOTP(ctx context.Context, raw string, password secret.String, digest []byte) error {
	if len(digest) != sha256.Size {
		return apierr.New("VALIDATION_FAILED", "a canonical request digest is required")
	}
	if s == nil || s.Store == nil {
		return apierr.New("UNAVAILABLE", "step-up authentication is unavailable")
	}
	claims, active, err := s.Introspect(ctx, raw, security.DefaultApplicationAudience)
	if err != nil {
		return err
	}
	if !active || claims.SessionID == "" {
		return apierr.New("UNAUTHENTICATED", "the access token is invalid")
	}
	if claims.Type != "user" {
		return apierr.New("USER_ACCOUNT_REQUIRED", "step-up requires a user account")
	}
	key := sha256.Sum256([]byte(config.StorageNamespace() + "-first-totp-step-up:" + claims.Subject))
	limiter := &store.RateLimiter{Store: s.Store}
	if s.Factors != nil && s.Factors.Limiter != nil {
		limiter = s.Factors.Limiter
	}
	allowed, retryAfter, err := limiter.Allow(
		store.WithoutRequestTransaction(ctx), "stepup:"+base64.RawURLEncoding.EncodeToString(key[:]), 5, 5*time.Minute,
	)
	if err != nil {
		return err
	}
	if !allowed {
		return apierr.WithRetryAfter(apierr.New("rate_limited", "too many password verification attempts"), retryAfter)
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		user, err := q.LockUserForStatus(ctx, db.LockUserForStatusParams{ID: claims.Subject})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("UNAUTHENTICATED", "the access token is invalid")
		}
		if err != nil {
			return err
		}
		if user.Status != "active" || user.DisabledAt.Valid {
			return apierr.New("UNAUTHENTICATED", "the access token is invalid")
		}
		count, err := q.CountTOTPFactors(ctx, db.CountTOTPFactorsParams{UserID: user.ID})
		if err != nil {
			return err
		}
		if count != 0 {
			return apierr.New("MFA_REQUIRED", "verify an existing authenticator to change factors")
		}
		method := "password"
		if user.PasswordHash == "" {
			method = "external"
		} else if password.Value() == "" || len(password.Value()) > security.MaxPasswordBytes || !security.DefaultPasswordHasher().Verify(password.Value(), user.PasswordHash) {
			return apierr.New("UNAUTHENTICATED", "the account credentials are invalid")
		}
		current, err := q.LockSessionForStepUp(ctx, db.LockSessionForStepUpParams{ID: claims.SessionID})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (current.UserID != user.ID || current.RevokedAt.Valid || !current.ExpiresAt.Time.After(time.Now().UTC())) {
			return apierr.New("UNAUTHENTICATED", "the access token is invalid")
		}
		if err != nil {
			return err
		}
		if method == "external" && (password.Value() != "" || !current.ExternalSourceID.Valid ||
			!slices.Contains(current.AuthMethods, "federated") || !current.AuthTime.Time.After(time.Now().UTC().Add(-5*time.Minute))) {
			return apierr.New("UNAUTHENTICATED", "sign in again before adding your first authenticator")
		}
		if _, err := q.SetSessionStepUp(ctx, db.SetSessionStepUpParams{
			ID: claims.SessionID, Operation: pgtype.Text{String: "me.factors.create", Valid: true},
			Digest: append([]byte(nil), digest...), Method: pgtype.Text{String: method, Valid: true},
		}); err != nil {
			return err
		}
		return audit.Write(ctx, q, "user", user.ID, "auth.session.step_up", claims.SessionID, "success")
	})
}

// ConsumeStepUpTx consumes the proof attached to ctx. It is intentionally a
// no-op when no proof was requested so internal service callers and Agent
// flows do not inherit a human-only requirement.
func (s *Service) ConsumeStepUpTx(ctx context.Context, q *db.Queries) error {
	requirement, ok := stepup.RequirementFromContext(ctx)
	if !ok {
		return nil
	}
	if s == nil {
		return apierr.New("UNAVAILABLE", "step-up authentication is unavailable")
	}
	if strings.TrimSpace(requirement.SessionID) == "" || strings.TrimSpace(requirement.Operation) == "" || len(requirement.Digest) != sha256.Size {
		return apierr.New("STEP_UP_REQUIRED", "complete step-up for this operation and request")
	}
	// An UPDATE may qualify a row before waiting for its lock. Take the
	// lock first so the consuming statement evaluates expiry after the wait.
	_, err := q.LockSessionForStepUp(ctx, db.LockSessionForStepUpParams{ID: requirement.SessionID})
	if err == nil {
		_, err = q.ConsumeSessionStepUp(ctx, db.ConsumeSessionStepUpParams{
			ID: requirement.SessionID, Operation: pgtype.Text{String: requirement.Operation, Valid: true}, Digest: requirement.Digest,
		})
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.New("STEP_UP_REQUIRED", "complete step-up for this operation and request")
	}
	return err
}
