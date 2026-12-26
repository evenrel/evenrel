package account

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	signInAttemptLifetime = 10 * time.Minute
	maxSignInFailures     = 5
)

type SignInChallenge struct {
	AttemptID       string                        `json:"attempt_id"`
	NextStep        string                        `json:"next_step"`
	SSOConnectionID string                        `json:"sso_connection_id,omitempty"`
	ExpiresAt       time.Time                     `json:"expires_at"`
	PasskeyOptions  *protocol.CredentialAssertion `json:"passkey_options,omitempty"`
}

func (s *Service) BeginPasskeySignIn(ctx context.Context, in LoginInput) (SignInChallenge, error) {
	email := strings.TrimSpace(strings.ToLower(in.Email))
	if !validEmail(email) {
		return SignInChallenge{}, apierr.New("invalid_request", "a valid email is required")
	}
	if err := s.allowLoginRateLimits(ctx, email, in.IP); err != nil {
		return SignInChallenge{}, err
	}
	if s.Sessions == nil || s.Sessions.Factors == nil {
		return SignInChallenge{}, apierr.New("UNAVAILABLE", "passkey sign-in is unavailable")
	}
	options, sessionData, expiresAt, err := s.Sessions.Factors.BeginPasskeyLogin()
	if err != nil {
		return SignInChallenge{}, err
	}
	var userID pgtype.Text
	row, err := s.Store.Queries().GetUserByEmail(ctx, db.GetUserByEmailParams{EmailNormalized: email})
	if err == nil {
		userID = pgtype.Text{String: row.ID, Valid: true}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return SignInChallenge{}, err
	}
	attempt, err := s.Store.Queries().CreatePasskeySignInAttempt(ctx, db.CreatePasskeySignInAttemptParams{
		ID: string(ids.New[ids.SignInAttemptID]("sia")), UserID: userID,
		EmailNormalized: email,
		ExpiresAt:       pgtype.Timestamptz{Time: expiresAt, Valid: true}, PasskeySession: sessionData,
		TargetSpaceID: nullableText(in.SpaceID),
	})
	if err != nil {
		return SignInChallenge{}, err
	}
	return SignInChallenge{AttemptID: attempt.ID, NextStep: "passkey", ExpiresAt: expiresAt, PasskeyOptions: options}, nil
}

// BeginSignIn creates a short-lived server-side workflow. The response is the
// same for known and unknown accounts; account existence is never exposed by
// the challenge metadata.
func (s *Service) BeginSignIn(ctx context.Context, in LoginInput) (SignInChallenge, error) {
	email := strings.TrimSpace(strings.ToLower(in.Email))
	if !validEmail(email) {
		return SignInChallenge{}, apierr.New("invalid_request", "a valid email is required")
	}
	if err := s.allowLoginRateLimits(ctx, email, in.IP); err != nil {
		return SignInChallenge{}, err
	}

	var userID pgtype.Text
	row, err := s.Store.Queries().GetUserByEmail(ctx, db.GetUserByEmailParams{EmailNormalized: email})
	if err == nil {
		userID = pgtype.Text{String: row.ID, Valid: true}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return SignInChallenge{}, err
	}
	expiresAt := time.Now().UTC().Add(signInAttemptLifetime)
	attempt, err := s.Store.Queries().CreateSignInAttempt(ctx, db.CreateSignInAttemptParams{
		ID: string(ids.New[ids.SignInAttemptID]("sia")), UserID: userID,
		EmailNormalized: email,
		ExpiresAt:       pgtype.Timestamptz{Time: expiresAt, Valid: true}, TargetSpaceID: nullableText(in.SpaceID),
	})
	if err != nil {
		return SignInChallenge{}, err
	}
	return SignInChallenge{AttemptID: attempt.ID, NextStep: "password", ExpiresAt: attempt.ExpiresAt.Time}, nil
}

// CompleteSignIn checks the password step and either issues a session or
// advances the locked workflow to TOTP when the account has that factor.
func (s *Service) CompleteSignIn(ctx context.Context, attemptID, password string, ip net.IP, userAgent string) (AuthResult, error) {
	attemptID = strings.TrimSpace(attemptID)
	if !ids.SignInAttemptID(attemptID).Valid() {
		return AuthResult{}, apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
	}
	if len(password) > security.MaxPasswordBytes {
		return AuthResult{}, apierr.New("invalid_credentials", "email or password is incorrect")
	}
	if err := s.allowSignInAttemptRateLimits(ctx, attemptID, ip); err != nil {
		return AuthResult{}, err
	}

	settings, err := s.signInSessionSettings(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	var user db.GetUserByIDRow
	var tokens session.Tokens
	var challengeExpires time.Time
	var requiresTOTP bool
	var disposition *apierr.Error
	var authenticationErr *apierr.Error
	err = s.Store.InTx(ctx, func(q *db.Queries) error {
		attempt, memberID, err := s.lockLocalSignInAttempt(ctx, q, attemptID)
		if err != nil {
			return err
		}
		if attempt.Method != "password" || attempt.PasswordVerifiedAt.Valid {
			return apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
		}
		if !attempt.UserID.Valid {
			_, err = q.IncrementSignInAttemptFailure(ctx, db.IncrementSignInAttemptFailureParams{ID: attemptID, MaxFailures: int32(maxSignInFailures)})
			if err != nil {
				return err
			}
			authenticationErr = apierr.New("invalid_credentials", "email or password is incorrect")
			return nil
		}
		user, err = q.GetUserByID(ctx, db.GetUserByIDParams{ID: attempt.UserID.String})
		if err != nil {
			return err
		}
		if user.EmailNormalized != attempt.EmailNormalized {
			return invalidLocalAttempt()
		}
		if user.PasswordHash == "" || !s.Passwords.Verify(password, user.PasswordHash) {
			_, err = q.IncrementSignInAttemptFailure(ctx, db.IncrementSignInAttemptFailureParams{ID: attemptID, MaxFailures: int32(maxSignInFailures)})
			if err != nil {
				return err
			}
			authenticationErr = apierr.New("invalid_credentials", "email or password is incorrect")
			return nil
		}
		if user.Status == "pending" {
			disposition = apierr.New("EMAIL_VERIFICATION_REQUIRED", "verify your email before signing in")
		} else if user.Status != "active" {
			disposition = apierr.New("UNAUTHENTICATED", "this account is not active")
		} else if user.PasswordResetRequiredAt.Valid {
			disposition = apierr.New("PASSWORD_RESET_REQUIRED", "reset your password before signing in")
		}
		if disposition != nil {
			return q.ConsumeSignInAttempt(ctx, db.ConsumeSignInAttemptParams{ID: attemptID})
		}
		if s.Passwords.NeedsRehash(user.PasswordHash) {
			upgraded, hashErr := s.Passwords.Hash(password)
			if hashErr != nil {
				return hashErr
			}
			if err := q.UpdatePassword(ctx, db.UpdatePasswordParams{ID: user.ID, PasswordHash: upgraded}); err != nil {
				return err
			}
			if err := audit.Write(ctx, q, "public", user.ID, "auth.password.rehash", user.ID, "success"); err != nil {
				return err
			}
		}
		factorCount, err := q.CountTOTPFactors(ctx, db.CountTOTPFactorsParams{UserID: user.ID})
		if err != nil {
			return err
		}
		if factorCount > 0 {
			if s.Sessions == nil || s.Sessions.Factors == nil {
				return apierr.New("UNAVAILABLE", "TOTP verification is unavailable")
			}
			if err := q.MarkSignInPasswordVerified(ctx, db.MarkSignInPasswordVerifiedParams{ID: attemptID}); err != nil {
				return err
			}
			requiresTOTP = true
			challengeExpires = attempt.ExpiresAt.Time
			return nil
		}
		tokens, err = s.finishSignInTx(ctx, q, settings, attempt, memberID, ip, userAgent, "")
		return err
	})
	if err != nil {
		return AuthResult{}, err
	}
	if authenticationErr != nil {
		return AuthResult{}, authenticationErr
	}
	if disposition != nil {
		return AuthResult{}, disposition
	}
	if requiresTOTP {
		return AuthResult{User: toPublicUser(user.ID, user.Email, user.EmailVerifiedAt.Valid, user.Status, user.CreatedAt.Time), AttemptID: attemptID, NextStep: "totp", ExpiresAt: &challengeExpires}, nil
	}
	return AuthResult{User: toPublicUser(user.ID, user.Email, user.EmailVerifiedAt.Valid, user.Status, user.CreatedAt.Time), Tokens: &tokens}, nil
}

func (s *Service) CompleteSignInTOTP(ctx context.Context, attemptID, code string, ip net.IP, userAgent string) (AuthResult, error) {
	attemptID = strings.TrimSpace(attemptID)
	if !ids.SignInAttemptID(attemptID).Valid() {
		return AuthResult{}, apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
	}
	if err := s.allowSignInAttemptRateLimits(ctx, attemptID, ip); err != nil {
		return AuthResult{}, err
	}
	if s.Sessions == nil || s.Sessions.Factors == nil {
		return AuthResult{}, apierr.New("UNAVAILABLE", "TOTP verification is unavailable")
	}
	settings, err := s.signInSessionSettings(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	var user db.GetUserByIDRow
	var tokens session.Tokens
	var authenticationErr *apierr.Error
	err = s.Store.InTx(ctx, func(q *db.Queries) error {
		attempt, memberID, err := s.lockLocalSignInAttempt(ctx, q, attemptID)
		if err != nil {
			return err
		}
		if !attempt.UserID.Valid {
			return invalidLocalAttempt()
		}
		if attempt.Method == "external" {
			if !attempt.ExternalSourceID.Valid || !attempt.ExternalVersion.Valid || s.CheckExternalSourceTx == nil {
				return invalidLocalAttempt()
			}
			if err := s.CheckExternalSourceTx(ctx, q, attempt.ExternalSourceID.String(), attempt.ExternalVersion.Int64); err != nil {
				return err
			}
			if _, err := lockExternalUser(ctx, q, attempt.UserID.String); err != nil {
				return err
			}
			if !attempt.ExpiresAt.Time.After(time.Now().UTC()) {
				return invalidLocalAttempt()
			}
		} else if attempt.Method != "password" || !attempt.PasswordVerifiedAt.Valid {
			return invalidLocalAttempt()
		}
		user, err = q.GetUserByID(ctx, db.GetUserByIDParams{ID: attempt.UserID.String})
		if err != nil {
			return err
		}
		if user.EmailNormalized != attempt.EmailNormalized {
			return invalidLocalAttempt()
		}
		if user.Status != "active" || user.DisabledAt.Valid || user.PasswordResetRequiredAt.Valid {
			return apierr.New("UNAUTHENTICATED", "this account is not active")
		}
		factorCount, err := q.CountTOTPFactors(ctx, db.CountTOTPFactorsParams{UserID: user.ID})
		if err != nil {
			return err
		}
		if factorCount == 0 {
			return apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
		}
		method := "otp"
		if len(code) == 12 {
			method = "backup_code"
			err = s.Sessions.Factors.ConsumeBackupCodeTx(ctx, q, user.ID, code)
		} else {
			err = s.Sessions.Factors.VerifyTOTPTxRateLimited(ctx, q, user.ID, "", code, time.Now().UTC())
		}
		if err != nil {
			var public *apierr.Error
			if !errors.Is(err, factor.ErrInvalidCode) && (!errors.As(err, &public) || public.Code != "rate_limited") {
				return err
			}
			if _, err := q.IncrementSignInAttemptFailure(ctx, db.IncrementSignInAttemptFailureParams{ID: attemptID, MaxFailures: int32(maxSignInFailures)}); err != nil {
				return err
			}
			if public != nil {
				authenticationErr = public
			} else {
				authenticationErr = apierr.New("invalid_credentials", "the one-time code is invalid")
			}
			return nil
		}
		tokens, err = s.finishSignInTx(ctx, q, settings, attempt, memberID, ip, userAgent, method)
		return err
	})
	if err != nil {
		return AuthResult{}, err
	}
	if authenticationErr != nil {
		return AuthResult{}, authenticationErr
	}
	return AuthResult{User: toPublicUser(user.ID, user.Email, user.EmailVerifiedAt.Valid, user.Status, user.CreatedAt.Time), Tokens: &tokens}, nil
}

func (s *Service) CompletePasskeySignIn(ctx context.Context, attemptID string, response json.RawMessage, ip net.IP, userAgent string) (AuthResult, error) {
	attemptID = strings.TrimSpace(attemptID)
	if !ids.SignInAttemptID(attemptID).Valid() {
		return AuthResult{}, apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
	}
	if err := s.allowSignInAttemptRateLimits(ctx, attemptID, ip); err != nil {
		return AuthResult{}, err
	}
	if s.Sessions == nil || s.Sessions.Factors == nil {
		return AuthResult{}, apierr.New("UNAVAILABLE", "passkey sign-in is unavailable")
	}
	settings, err := s.signInSessionSettings(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	var user db.GetUserByIDRow
	var tokens session.Tokens
	var authenticationErr *apierr.Error
	err = s.Store.InTx(ctx, func(q *db.Queries) error {
		attempt, memberID, err := s.lockLocalSignInAttempt(ctx, q, attemptID)
		if err != nil {
			return err
		}
		if attempt.Method != "passkey" {
			return apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
		}
		if !attempt.UserID.Valid {
			if _, err := q.IncrementSignInAttemptFailure(ctx, db.IncrementSignInAttemptFailureParams{ID: attemptID, MaxFailures: int32(maxSignInFailures)}); err != nil {
				return err
			}
			if err := q.ConsumeSignInAttempt(ctx, db.ConsumeSignInAttemptParams{ID: attemptID}); err != nil {
				return err
			}
			authenticationErr = apierr.New("invalid_credentials", "passkey is invalid")
			return nil
		}
		user, err = q.GetUserByID(ctx, db.GetUserByIDParams{ID: attempt.UserID.String})
		if err != nil {
			return err
		}
		if user.EmailNormalized != attempt.EmailNormalized {
			return invalidLocalAttempt()
		}
		if user.Status != "active" || user.DisabledAt.Valid || user.PasswordResetRequiredAt.Valid {
			if _, err := q.IncrementSignInAttemptFailure(ctx, db.IncrementSignInAttemptFailureParams{ID: attemptID, MaxFailures: int32(maxSignInFailures)}); err != nil {
				return err
			}
			if err := q.ConsumeSignInAttempt(ctx, db.ConsumeSignInAttemptParams{ID: attemptID}); err != nil {
				return err
			}
			authenticationErr = apierr.New("invalid_credentials", "passkey is invalid")
			return nil
		}
		err = s.Sessions.Factors.VerifyPasskeyTx(ctx, q, user.ID, attempt.PasskeySession, response)
		var public *apierr.Error
		if errors.Is(err, factor.ErrInvalidPasskey) || errors.Is(err, factor.ErrClonedPasskey) || (errors.As(err, &public) && public.Code == "UNAUTHENTICATED") {
			if _, failureErr := q.IncrementSignInAttemptFailure(ctx, db.IncrementSignInAttemptFailureParams{ID: attemptID, MaxFailures: int32(maxSignInFailures)}); failureErr != nil {
				return failureErr
			}
			if errors.Is(err, factor.ErrClonedPasskey) {
				if auditErr := audit.Write(ctx, q, "user", user.ID, "factor.passkey.clone_detected", user.ID, "failure"); auditErr != nil {
					return auditErr
				}
			}
			if consumeErr := q.ConsumeSignInAttempt(ctx, db.ConsumeSignInAttemptParams{ID: attemptID}); consumeErr != nil {
				return consumeErr
			}
			authenticationErr = apierr.New("invalid_credentials", "passkey is invalid")
			return nil
		}
		if err != nil {
			return err
		}
		tokens, err = s.finishSignInTx(ctx, q, settings, attempt, memberID, ip, userAgent, "")
		if err != nil {
			return err
		}
		return audit.Write(ctx, q, "user", user.ID, "factor.passkey.sign_in", user.ID, "success")
	})
	if err != nil {
		return AuthResult{}, err
	}
	if authenticationErr != nil {
		return AuthResult{}, authenticationErr
	}
	return AuthResult{User: toPublicUser(user.ID, user.Email, user.EmailVerifiedAt.Valid, user.Status, user.CreatedAt.Time), Tokens: &tokens}, nil
}

func (s *Service) lockLocalSignInAttempt(ctx context.Context, q *db.Queries, id string) (db.SignInAttempt, string, error) {
	userID, err := q.GetSignInAttemptUserHint(ctx, db.GetSignInAttemptUserHintParams{ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return db.SignInAttempt{}, "", invalidLocalAttempt()
	}
	if err != nil {
		return db.SignInAttempt{}, "", err
	}
	if userID.Valid {
		if _, err := q.LockUserForAuthorization(ctx, db.LockUserForAuthorizationParams{ID: userID.String}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				err = invalidLocalAttempt()
			}
			return db.SignInAttempt{}, "", err
		}
	}
	attempt, err := q.LockSignInAttempt(ctx, db.LockSignInAttemptParams{ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return db.SignInAttempt{}, "", invalidLocalAttempt()
	}
	if err != nil {
		return db.SignInAttempt{}, "", err
	}
	if attempt.UserID != userID || attempt.ConsumedAt.Valid || attempt.LockedAt.Valid || !attempt.ExpiresAt.Time.After(time.Now().UTC()) {
		return db.SignInAttempt{}, "", invalidLocalAttempt()
	}
	memberID := ""
	if userID.Valid {
		memberID, err = s.defaultMemberIDTx(ctx, q, userID.String, attempt.TargetSpaceID.String)
		if err != nil {
			return db.SignInAttempt{}, "", err
		}
	}
	// Acquire the member before the domain lock, as policy changes lock the
	// acting member first. Independent members can authenticate concurrently.
	if memberID != "" {
		if _, err := q.LockMemberForAuthorization(ctx, db.LockMemberForAuthorizationParams{ID: memberID}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				err = invalidLocalAttempt()
			}
			return db.SignInAttempt{}, "", err
		}
	}
	if s.SignInPolicy != nil {
		if err := s.SignInPolicy.CheckLocalSignInTx(ctx, q, attempt.EmailNormalized, attempt.TargetSpaceID.String); err != nil {
			return db.SignInAttempt{}, "", err
		}
	}
	if !attempt.ExpiresAt.Time.After(time.Now().UTC()) {
		return db.SignInAttempt{}, "", invalidLocalAttempt()
	}
	return attempt, memberID, nil
}

func (s *Service) signInSessionSettings(ctx context.Context) (session.Settings, error) {
	if s.Sessions == nil || s.Sessions.Settings == nil {
		return session.Settings{}, apierr.New("UNAVAILABLE", "session issuance is unavailable")
	}
	return s.Sessions.Settings(ctx)
}

type signInSessionBindingKey struct{}

// WithSignInSessionBinding attaches the issued session to an interaction
// before committing the sign-in attempt. A binding error rolls back issuance.
func WithSignInSessionBinding(ctx context.Context, bind func(context.Context, *db.Queries, string, string) error) context.Context {
	return context.WithValue(ctx, signInSessionBindingKey{}, bind)
}

func (s *Service) finishSignInTx(ctx context.Context, q *db.Queries, settings session.Settings, attempt db.SignInAttempt, memberID string, ip net.IP, userAgent, secondFactor string) (session.Tokens, error) {
	attemptID, userID := attempt.ID, attempt.UserID.String
	if err := q.ConsumeSignInAttempt(ctx, db.ConsumeSignInAttemptParams{ID: attemptID}); err != nil {
		return session.Tokens{}, err
	}
	var tokens session.Tokens
	var err error
	switch attempt.Method {
	case "external":
		tokens, err = s.Sessions.CreateForExternalTx(ctx, q, settings, userID, memberID, ip, userAgent, attempt.ExternalSourceID, secondFactor)
		if err == nil {
			err = audit.Write(ctx, q, "user", userID, "auth.external.sign_in", attempt.ExternalSourceID.String(), "success")
		}
	case "password":
		methods := []string{"pwd"}
		if secondFactor != "" {
			methods = append(methods, secondFactor)
		}
		tokens, err = s.Sessions.CreateForMemberWithMethodsTx(ctx, q, settings, userID, memberID, ip, userAgent, len(methods), methods)
	case "passkey":
		tokens, err = s.Sessions.CreateForMemberWithMethodsTx(ctx, q, settings, userID, memberID, ip, userAgent, 2, []string{"webauthn"})
	default:
		return session.Tokens{}, invalidLocalAttempt()
	}
	if err != nil {
		return session.Tokens{}, err
	}
	if bind, ok := ctx.Value(signInSessionBindingKey{}).(func(context.Context, *db.Queries, string, string) error); ok {
		if err := bind(ctx, q, attemptID, tokens.SessionID); err != nil {
			return session.Tokens{}, err
		}
	}
	return tokens, nil
}

func invalidLocalAttempt() error {
	return apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
}

// ScrubExpiredSignInAttempts leaves the workflow ID and outcome available to
// OIDC and replay checks. Each batch releases its row locks before the next.
func (s *Service) ScrubExpiredSignInAttempts(ctx context.Context) error {
	// River can run before the first readiness probe, including on an older schema.
	if err := store.CheckMigrationVersion(ctx, s.Store.Pool); err != nil {
		return err
	}
	for range 10 {
		n, err := s.Store.Queries().ScrubExpiredSignInAttempts(ctx)
		if err != nil || n == 0 {
			return err
		}
	}
	return nil
}

func (s *Service) allowSignInAttemptRateLimits(ctx context.Context, attemptID string, ip net.IP) error {
	if err := s.allowRateLimit(ctx, "sign_in_complete:ip", rateIdentity(ip), 30, time.Minute); err != nil {
		return err
	}
	attemptEmail, err := s.Store.Queries().GetSignInAttemptRateIdentity(ctx, db.GetSignInAttemptRateIdentityParams{ID: attemptID})
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.New("invalid_grant", "sign-in attempt is invalid or expired")
	}
	if err != nil {
		return err
	}
	if err := s.allowRateLimit(ctx, "login:account", attemptEmail, 10, time.Minute); err != nil {
		return err
	}
	return s.allowRateLimit(ctx, "login:pair", rateIdentity(ip)+":"+attemptEmail, 5, time.Minute)
}

func (s *Service) allowLoginRateLimits(ctx context.Context, email string, ip net.IP) error {
	identity := rateIdentity(ip)
	for _, bucket := range []struct {
		kind, value string
		limit       int
		window      time.Duration
	}{
		{"login:ip", identity, 30, time.Minute},
		{"login:account", email, 10, time.Minute},
		{"login:pair", identity + ":" + email, 5, time.Minute},
	} {
		if err := s.allowRateLimit(ctx, bucket.kind, bucket.value, bucket.limit, bucket.window); err != nil {
			return err
		}
	}
	return nil
}

func nullableText(value string) pgtype.Text {
	if strings.TrimSpace(value) == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: value, Valid: true}
}
