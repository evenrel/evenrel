package factor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/config"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/stepup"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/jackc/pgx/v5"
)

type TOTPEnrollment struct {
	ID        string
	Secret    secret.String
	URI       string
	ExpiresAt time.Time
}

func (s *Service) PrepareTOTPEnrollment(ctx context.Context, userID, sessionID, email, name string) (TOTPEnrollment, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return TOTPEnrollment{}, apierr.New("VALIDATION_FAILED", "factor name must be between 1 and 100 bytes")
	}
	requirement, ok := stepup.RequirementFromContext(ctx)
	if !ok || requirement.SessionID != sessionID || requirement.Operation != "me.factors.create" {
		return TOTPEnrollment{}, apierr.New("STEP_UP_REQUIRED", "complete step-up for this authenticator setup")
	}
	if s.StepUp == nil {
		return TOTPEnrollment{}, apierr.New("UNAVAILABLE", "step-up authentication is unavailable")
	}
	key, err := s.newTOTP(userID, email)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	aead, err := s.cipher()
	if err != nil {
		return TOTPEnrollment{}, err
	}
	raw := []byte(key.Secret())
	defer clear(raw)
	ciphertext, err := seal(aead, raw)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	enrollment := TOTPEnrollment{ID: string(ids.New[ids.FactorID]("fac")), Secret: secret.New(string(raw)), URI: key.URL()}
	err = s.Store.InTx(ctx, func(q *db.Queries) error {
		if err := lockTOTPEnrollmentSession(ctx, q, userID, sessionID); err != nil {
			return err
		}
		if err := s.StepUp.ConsumeStepUpTx(ctx, q); err != nil {
			return err
		}
		expires, err := q.PutTOTPEnrollment(ctx, db.PutTOTPEnrollmentParams{
			UserID: userID, ID: enrollment.ID, SessionID: sessionID, Name: name, SecretCiphertext: ciphertext,
		})
		if err != nil {
			return err
		}
		enrollment.ExpiresAt = expires.Time
		return audit.Write(ctx, q, "user", userID, "factor.totp.setup", enrollment.ID, "success")
	})
	if err != nil {
		return TOTPEnrollment{}, err
	}
	return enrollment, nil
}

func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, userID, sessionID, setupID, code string) error {
	if !ids.FactorID(setupID).Valid() || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return apierr.New("VALIDATION_FAILED", "an authenticator setup and six-digit code are required")
	}
	digest := sha256.Sum256([]byte(config.StorageNamespace() + "-confirm-totp:" + userID))
	allowed, retryAfter, err := (store.RateLimiter{Store: s.Store}).Allow(
		store.WithoutRequestTransaction(ctx), base64.RawURLEncoding.EncodeToString(digest[:]), 5, 5*time.Minute,
	)
	if err != nil {
		return err
	}
	if !allowed {
		return apierr.WithRetryAfter(apierr.New("rate_limited", "too many authenticator setup attempts"), retryAfter)
	}
	const unavailable = "the authenticator setup expired or was replaced"
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		if err := lockTOTPEnrollmentSession(ctx, q, userID, sessionID); err != nil {
			return err
		}
		enrollment, err := q.GetCurrentTOTPEnrollment(ctx, db.GetCurrentTOTPEnrollmentParams{
			UserID: userID, ID: setupID, SessionID: sessionID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("NOT_FOUND", unavailable)
		}
		if err != nil {
			return err
		}
		if enrollment.SecretCiphertext == nil {
			// A completed setup retains its receipt without retaining the setup key.
			return nil
		}
		if err := createTOTPFactor(ctx, q, setupID, userID, enrollment.Name, enrollment.SecretCiphertext); err != nil {
			return err
		}
		if err := s.VerifyTOTPTx(ctx, q, userID, setupID, code, time.Now().UTC()); err != nil {
			if errors.Is(err, ErrInvalidCode) {
				return apierr.New("invalid_grant", "the authenticator code is invalid")
			}
			return err
		}
		confirmed, err := q.ConfirmTOTPEnrollment(ctx, db.ConfirmTOTPEnrollmentParams{UserID: userID})
		if err != nil {
			return err
		}
		if confirmed != 1 {
			return apierr.New("NOT_FOUND", unavailable)
		}
		return audit.Write(ctx, q, "user", userID, "factor.totp.create", setupID, "success")
	})
}

func lockTOTPEnrollmentSession(ctx context.Context, q *db.Queries, userID, sessionID string) error {
	if !ids.SessionID(sessionID).Valid() {
		return apierr.New("UNAUTHENTICATED", "the access token has no session")
	}
	user, err := q.LockUserForStatus(ctx, db.LockUserForStatusParams{ID: userID})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (user.Status != "active" || user.DisabledAt.Valid) {
		return apierr.New("UNAUTHENTICATED", "the account is unavailable")
	}
	if err != nil {
		return err
	}
	current, err := q.LockSessionForStepUp(ctx, db.LockSessionForStepUpParams{ID: sessionID})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (current.UserID != userID || current.RevokedAt.Valid || !current.ExpiresAt.Time.After(time.Now().UTC())) {
		return apierr.New("UNAUTHENTICATED", "the access token is invalid")
	}
	return err
}
