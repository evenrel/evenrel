package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func opaqueToken(prefix string) (string, []byte, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", nil, e
	}
	raw := prefix + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	return raw, sum[:], nil
}

func (s *Service) CreatePendingInvitedUserTx(ctx context.Context, q *db.Queries, email, passwordHash string) (User, error) {
	if s == nil || s.Mailer == nil {
		return User{}, apierr.New("UNAVAILABLE", "email verification delivery is unavailable")
	}
	u, err := q.CreateUser(ctx, db.CreateUserParams{
		ID: string(ids.New[ids.UserID]("usr")), Email: email, EmailNormalized: email,
		PasswordHash: passwordHash, Status: "pending",
	})
	if err != nil {
		return User{}, err
	}
	if err := s.enqueueEmailVerificationTx(ctx, q, u.ID, email); err != nil {
		return User{}, err
	}
	if err := audit.Write(ctx, q, "public", u.ID, "auth.register", u.ID, "success"); err != nil {
		return User{}, err
	}
	return toPublicUser(u.ID, u.Email, false, u.Status, u.CreatedAt.Time), nil
}

func (s *Service) enqueueEmailVerificationTx(ctx context.Context, q *db.Queries, userID, email string) error {
	verification, verificationHash, err := opaqueToken("ev_")
	if err != nil {
		return err
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := q.CreateEmailVerificationToken(ctx, db.CreateEmailVerificationTokenParams{
		ID: string(ids.New[ids.ID]("evt")), UserID: userID,
		TokenHash: verificationHash, ExpiresAt: pgTime(expiresAt),
	}); err != nil {
		return err
	}
	return s.Mailer.EnqueueVerificationTx(ctx, q, email, secret.New(verification), expiresAt)
}

// ResendEmailVerification replaces the link for a pending account after password proof.
// An ineligible account or incorrect password produces the same public result.
func (s *Service) ResendEmailVerification(ctx context.Context, email, password string, ip net.IP) error {
	email = strings.TrimSpace(strings.ToLower(email))
	if !validEmail(email) || password == "" || len(password) > security.MaxPasswordBytes {
		return apierr.New("invalid_request", "a valid email and password are required")
	}
	if s.Mailer == nil {
		return apierr.New("UNAVAILABLE", "email verification delivery is unavailable")
	}
	if err := s.allowLoginRateLimits(ctx, email, ip); err != nil {
		return err
	}
	user, err := s.Store.Queries().GetUserByEmail(ctx, db.GetUserByEmailParams{EmailNormalized: email})
	if errors.Is(err, pgx.ErrNoRows) {
		// Do equivalent password work before returning the generic acknowledgement.
		_, err = s.Passwords.Hash(password)
		return err
	}
	if err != nil {
		return err
	}
	if user.PasswordHash == "" || !s.Passwords.Verify(password, user.PasswordHash) || user.Status != "pending" || user.EmailVerifiedAt.Valid || user.PasswordResetRequiredAt.Valid {
		return nil
	}
	if err := s.allowRateLimit(ctx, "verify:resend:account", user.ID, 3, time.Hour); err != nil {
		return err
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		current, err := q.LockUserForStatus(ctx, db.LockUserForStatusParams{ID: user.ID})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if current.Status != "pending" || current.EmailVerifiedAt.Valid || current.PasswordResetRequiredAt.Valid ||
			current.EmailNormalized != email || current.PasswordHash != user.PasswordHash {
			return nil
		}
		if err := q.ExpirePendingEmailVerificationTokens(ctx, db.ExpirePendingEmailVerificationTokensParams{UserID: current.ID}); err != nil {
			return err
		}
		if err := s.enqueueEmailVerificationTx(ctx, q, current.ID, current.Email); err != nil {
			return err
		}
		return audit.Write(ctx, q, "public", current.ID, "auth.email.resend", current.ID, "success")
	})
}
func (s *Service) CreateEmailVerification(ctx context.Context, userID string) (string, error) {
	raw, hash, e := opaqueToken("ev_")
	if e != nil {
		return "", e
	}
	e = s.Store.InTx(ctx, func(q *db.Queries) error {
		return q.CreateEmailVerificationToken(ctx, db.CreateEmailVerificationTokenParams{ID: string(ids.New[ids.ID]("evt")), UserID: userID, TokenHash: hash, ExpiresAt: pgTime(time.Now().UTC().Add(24 * time.Hour))})
	})
	return raw, e
}

// EmailVerification carries proof that passed the shared email verification rate limits.
// Completion must still lock the account and consume the unexpired token.
type EmailVerification struct {
	userID string
	hash   [sha256.Size]byte
}

func (s *Service) VerifyEmail(ctx context.Context, raw string, ips ...net.IP) error {
	verification, err := s.PrepareEmailVerification(ctx, raw, firstIP(ips))
	if err != nil {
		return err
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		_, err := s.VerifyEmailTx(ctx, q, verification)
		return err
	})
}

func (s *Service) PrepareEmailVerification(ctx context.Context, raw string, clientIP net.IP) (EmailVerification, error) {
	raw = strings.TrimSpace(raw)
	sum := sha256.Sum256([]byte(raw))
	ip := rateIdentity(clientIP)
	if err := s.allowRateLimit(ctx, "verify:ip", ip, 30, time.Hour); err != nil {
		return EmailVerification{}, err
	}
	accountID := "token:" + base64.RawURLEncoding.EncodeToString(sum[:])
	userID, err := s.Store.Queries().GetEmailVerificationTokenUser(ctx, db.GetEmailVerificationTokenUserParams{TokenHash: sum[:]})
	if err == nil {
		accountID = "account:" + userID
		if err := s.allowRateLimit(ctx, "verify:account", userID, 10, time.Hour); err != nil {
			return EmailVerification{}, err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return EmailVerification{}, err
	}
	if err := s.allowRateLimit(ctx, "verify:pair", ip+":"+accountID, 5, time.Hour); err != nil {
		return EmailVerification{}, err
	}
	if userID == "" {
		return EmailVerification{}, invalidEmailVerification()
	}
	return EmailVerification{userID: userID, hash: sum}, nil
}

func (s *Service) VerifyEmailTx(ctx context.Context, q *db.Queries, verification EmailVerification) (string, error) {
	if err := s.consumeEmailVerificationTx(ctx, q, verification); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", invalidEmailVerification()
		}
		return "", err
	}
	return verification.userID, nil
}

func (s *Service) consumeEmailVerificationTx(ctx context.Context, q *db.Queries, verification EmailVerification) error {
	userID := verification.userID
	// Resend and verification both lock the account before touching its tokens.
	user, err := q.LockUserForStatus(ctx, db.LockUserForStatusParams{ID: userID})
	if err != nil {
		return err
	}
	if user.Status != "pending" {
		return pgx.ErrNoRows
	}
	if _, err := q.ConsumeEmailVerificationToken(ctx, db.ConsumeEmailVerificationTokenParams{TokenHash: verification.hash[:]}); err != nil {
		return err
	}
	if _, err := q.MarkEmailVerified(ctx, db.MarkEmailVerifiedParams{ID: userID}); err != nil {
		return err
	}
	if s.Invitations != nil {
		if err := s.Invitations.FinalizeVerifiedUserTx(ctx, q, userID); err != nil {
			return err
		}
	} else if _, err := q.GetPendingInvitationForUser(ctx, db.GetPendingInvitationForUserParams{UserID: userID}); err == nil {
		return apierr.New("UNAVAILABLE", "invitation acceptance is unavailable")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return audit.Write(ctx, q, "public", userID, "auth.email.verify", userID, "success")
}

func invalidEmailVerification() error {
	return apierr.New("invalid_grant", "verification token is invalid or expired")
}

func (s *Service) RequestPasswordReset(ctx context.Context, email string, ips ...net.IP) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	ip := rateIdentity(firstIP(ips))
	for _, bucket := range []struct {
		kind, value string
		limit       int
	}{
		{"reset:ip", ip, 30},
		{"reset:account", email, 10},
		{"reset:pair", ip + ":" + email, 5},
	} {
		if err := s.allowRateLimit(ctx, bucket.kind, bucket.value, bucket.limit, time.Hour); err != nil {
			return "", err
		}
	}
	u, e := s.Store.Queries().GetUserByEmail(ctx, db.GetUserByEmailParams{EmailNormalized: email})
	if e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return "", nil
		}
		return "", e
	}
	if u.PasswordHash == "" {
		allowed, err := s.Store.Queries().CanSetDirectoryPassword(ctx, db.CanSetDirectoryPasswordParams{UserID: u.ID})
		if err != nil || !allowed {
			return "", err
		}
	}
	raw, hash, e := opaqueToken("pr_")
	if e != nil {
		return "", e
	}
	e = s.Store.InTx(ctx, func(q *db.Queries) error {
		expiresAt := time.Now().UTC().Add(time.Hour)
		if err := q.CreatePasswordResetToken(ctx, db.CreatePasswordResetTokenParams{ID: string(ids.New[ids.ID]("prt")), UserID: u.ID, TokenHash: hash, ExpiresAt: pgTime(expiresAt)}); err != nil {
			return err
		}
		if s.Mailer != nil {
			return s.Mailer.EnqueuePasswordResetTx(ctx, q, email, secret.New(raw), expiresAt)
		}
		return nil
	})
	return raw, e
}
func (s *Service) ResetPassword(ctx context.Context, raw, password string, ips ...net.IP) error {
	raw = strings.TrimSpace(raw)
	tokenHash := sha256Bytes(raw)
	ip := rateIdentity(firstIP(ips))
	if err := s.allowRateLimit(ctx, "reset:ip", ip, 30, time.Hour); err != nil {
		return err
	}
	accountID := "token:" + base64.RawURLEncoding.EncodeToString(tokenHash)
	if userID, lookupErr := s.Store.Queries().GetPasswordResetTokenUser(ctx, db.GetPasswordResetTokenUserParams{TokenHash: tokenHash}); lookupErr == nil {
		accountID = "account:" + userID
		if err := s.allowRateLimit(ctx, "reset:account", userID, 10, time.Hour); err != nil {
			return err
		}
	} else if !errors.Is(lookupErr, pgx.ErrNoRows) {
		return lookupErr
	}
	if err := s.allowRateLimit(ctx, "reset:pair", ip+":"+accountID, 5, time.Hour); err != nil {
		return err
	}
	if len(password) < 12 {
		return apierr.New("invalid_request", "password does not meet the configured minimum length")
	}
	if len(password) > security.MaxPasswordBytes {
		return apierr.New("invalid_request", "password exceeds the maximum length")
	}
	hash, e := s.Passwords.Hash(password)
	if e != nil {
		return e
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		v, e := q.ConsumePasswordResetToken(ctx, db.ConsumePasswordResetTokenParams{TokenHash: tokenHash})
		if e != nil {
			if errors.Is(e, pgx.ErrNoRows) {
				return apierr.New("invalid_grant", "password reset token is invalid or expired")
			}
			return e
		}
		user, err := q.LockUserForStatus(ctx, db.LockUserForStatusParams{ID: v})
		if err != nil {
			return err
		}
		if user.PasswordHash == "" {
			allowed, err := q.CanSetDirectoryPassword(ctx, db.CanSetDirectoryPasswordParams{UserID: v})
			if err != nil {
				return err
			}
			if !allowed {
				return apierr.New("invalid_grant", "password reset token is invalid or expired")
			}
		}
		if e = q.UpdatePassword(ctx, db.UpdatePasswordParams{ID: v, PasswordHash: hash}); e != nil {
			return e
		}
		if e = q.ClearPasswordResetRequired(ctx, db.ClearPasswordResetRequiredParams{ID: v}); e != nil {
			return e
		}
		if e = RevokeAllUserSessionsTx(ctx, q, v); e != nil {
			return e
		}
		return audit.Write(ctx, q, "public", v, "auth.password.reset", v, "success")
	})
}
func firstIP(ips []net.IP) net.IP {
	if len(ips) == 0 {
		return nil
	}
	return ips[0]
}
func sha256Bytes(v string) []byte { sum := sha256.Sum256([]byte(strings.TrimSpace(v))); return sum[:] }

func pgTime(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
