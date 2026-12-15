package account

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/stepup"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// ExternalLogin carries evidence from a completed host-side protocol exchange.
// EmailVerified requires explicit approval of the source's email assertions.
type ExternalLogin struct {
	SourceID, Subject, Email, Name                string
	IPString, UserAgent, InvitationToken, SpaceID string
	Version                                       int64
	EmailVerified, AllowRegistration              bool
	RequireVerifiedEmail                          bool
	BindBrowser                                   func(context.Context, *db.Queries, string, string) error
}

func (in ExternalLogin) identity() (db.FindUserExternalIdentityParams, error) {
	var source pgtype.UUID
	if source.Scan(in.SourceID) != nil || source.String() != in.SourceID || in.Version < 1 ||
		len(in.Subject) > 512 || strings.TrimSpace(in.Subject) == "" || !utf8.ValidString(in.Subject) ||
		strings.ContainsAny(in.Subject, "\x00\r\n") || in.SpaceID != "" && !ids.SpaceID(in.SpaceID).Valid() {
		return db.FindUserExternalIdentityParams{}, apierr.New("invalid_grant", "invalid external identity")
	}
	return db.FindUserExternalIdentityParams{SourceID: source, Subject: in.Subject}, nil
}

// AuthenticateExternal resolves exclusively by source and subject. Both the
// identity and the browser interaction commit together with the sign-in.
func (s *Service) AuthenticateExternal(ctx context.Context, in ExternalLogin) (AuthResult, error) {
	identity, err := in.identity()
	if err != nil {
		return AuthResult{}, err
	}
	if s.CheckExternalSourceTx == nil || s.Settings == nil {
		return AuthResult{}, apierr.New("UNAVAILABLE", "external sign-in is unavailable")
	}
	ip := net.ParseIP(in.IPString)
	if err := s.allowLoginRateLimits(ctx, in.SourceID+":"+in.Subject, ip); err != nil {
		return AuthResult{}, err
	}
	settings, err := s.signInSessionSettings(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	var result AuthResult
	err = s.Store.InTx(ctx, func(q *db.Queries) error {
		if err := s.CheckExternalSourceTx(ctx, q, in.SourceID, in.Version); err != nil {
			return err
		}
		id, err := q.FindUserExternalIdentity(ctx, identity)
		if errors.Is(err, pgx.ErrNoRows) {
			id, err = s.registerExternalTx(ctx, q, in, identity)
		}
		if err != nil {
			return err
		}
		u, err := lockExternalUser(ctx, q, id)
		if err != nil {
			return err
		}
		// Unlink serializes on the user lock. A pre-lock lookup is only a hint.
		current, err := q.FindUserExternalIdentity(ctx, identity)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && current != id {
			return invalidLocalAttempt()
		}
		if err != nil {
			return err
		}
		memberID, err := s.defaultMemberIDTx(ctx, q, id, in.SpaceID)
		if err != nil {
			return err
		}
		if memberID != "" {
			if _, err := q.LockMemberForAuthorization(ctx, db.LockMemberForAuthorizationParams{ID: memberID}); err != nil {
				return err
			}
		}
		if s.SignInPolicy != nil {
			if err := s.SignInPolicy.CheckLocalSignInTx(ctx, q, u.EmailNormalized, in.SpaceID); err != nil {
				return err
			}
		}
		factors, err := q.CountTOTPFactors(ctx, db.CountTOTPFactorsParams{UserID: id})
		if err != nil {
			return err
		}
		result.User = toPublicUser(id, u.Email, u.EmailVerifiedAt.Valid, u.Status, u.CreatedAt.Time)
		var sessionID string
		if factors != 0 {
			if s.Sessions.Factors == nil {
				return apierr.New("UNAVAILABLE", "TOTP verification is unavailable")
			}
			attempt, err := q.CreateExternalSignInAttempt(ctx, db.CreateExternalSignInAttemptParams{
				ID: string(ids.New[ids.SignInAttemptID]("sia")), UserID: id, EmailNormalized: u.EmailNormalized,
				Ip: nullableText(rateIdentity(ip)), UserAgent: nullableText(in.UserAgent), TargetSpaceID: nullableText(in.SpaceID),
				SourceID: identity.SourceID, Version: in.Version, ExpiresAt: pgTime(time.Now().UTC().Add(signInAttemptLifetime)),
			})
			if err != nil {
				return err
			}
			result.AttemptID, result.NextStep, result.ExpiresAt = attempt.ID, "totp", &attempt.ExpiresAt.Time
		} else {
			tokens, err := s.Sessions.CreateForExternalTx(ctx, q, settings, id, memberID, ip, in.UserAgent, identity.SourceID, "")
			if err != nil {
				return err
			}
			result.Tokens, sessionID = &tokens, tokens.SessionID
			if err := audit.Write(ctx, q, "user", id, "auth.external.sign_in", in.SourceID, "success"); err != nil {
				return err
			}
		}
		if in.BindBrowser != nil {
			return in.BindBrowser(ctx, q, result.AttemptID, sessionID)
		}
		return nil
	})
	if err != nil {
		return AuthResult{}, externalConflict(err)
	}
	return result, nil
}

func (s *Service) registerExternalTx(ctx context.Context, q *db.Queries, in ExternalLogin, identity db.FindUserExternalIdentityParams) (string, error) {
	if !in.AllowRegistration {
		return "", apierr.New("forbidden", "sign in with an existing account to link this provider")
	}
	settings, err := s.Settings.GetTx(ctx, q)
	if err != nil {
		return "", err
	}
	invited := in.InvitationToken != ""
	if !permitsRegistration(settings.RegistrationMode, invited) {
		return "", apierr.New("forbidden", "registration is not open")
	}
	email := ""
	if in.EmailVerified && strings.TrimSpace(in.Email) != "" {
		email = strings.ToLower(strings.TrimSpace(in.Email))
		parsed, err := mail.ParseAddress(email)
		if err != nil || len(email) > 254 || parsed.Address != email {
			return "", apierr.New("invalid_grant", "the verified email is invalid")
		}
	}
	if in.RequireVerifiedEmail && email == "" {
		return "", apierr.New("EMAIL_VERIFICATION_REQUIRED", "choose a provider that shares a verified email address to create an account")
	}
	if invited {
		if s.Invitations == nil || email == "" {
			return "", apierr.New("invalid_grant", "invited registration requires a verified email")
		}
		if err := s.Invitations.CheckSignUpInvitationTx(ctx, q, in.InvitationToken, email); err != nil {
			return "", err
		}
	}
	name := strings.TrimSpace(in.Name)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 128 || strings.ContainsAny(name, "\x00\r\n") {
		return "", apierr.New("invalid_grant", "the user name is invalid")
	}
	user, err := q.CreatePasswordlessUser(ctx, db.CreatePasswordlessUserParams{
		ID: string(ids.New[ids.UserID]("usr")), Email: email, DisplayName: name,
	})
	if err != nil {
		return "", err
	}
	if err := q.CreateUserExternalIdentity(ctx, db.CreateUserExternalIdentityParams{
		SourceID: identity.SourceID, Subject: identity.Subject, UserID: user.ID,
	}); err != nil {
		return "", err
	}
	if s.Authorization != nil {
		if name == "" {
			name = user.ID
		}
		if _, err := s.Authorization.EnsureDefaultMembershipTx(ctx, q, user.ID, name); err != nil {
			return "", err
		}
	}
	return user.ID, audit.WriteWithMetadata(ctx, q, "public", user.ID, "auth.register", user.ID, "success",
		map[string]string{"identity_source_id": in.SourceID})
}

func externalConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return apierr.New("conflict", "the identity is already registered; sign in to link a provider")
	}
	return err
}

func lockExternalUser(ctx context.Context, q *db.Queries, userID string) (db.LockUserForStatusRow, error) {
	u, err := q.LockUserForStatus(ctx, db.LockUserForStatusParams{ID: userID})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (u.Status != "active" || u.DisabledAt.Valid || u.PasswordResetRequiredAt.Valid) {
		return u, apierr.New("UNAUTHENTICATED", "the account is unavailable")
	}
	if err != nil {
		return u, err
	}
	operators, err := q.CountOperatorsForUser(ctx, db.CountOperatorsForUserParams{UserID: userID})
	if err != nil {
		return u, err
	}
	managed, err := q.IsManagedUser(ctx, db.IsManagedUserParams{UserID: userID})
	if err != nil {
		return u, err
	}
	if operators != 0 || managed {
		return u, apierr.New("forbidden", "this account requires its designated sign-in method")
	}
	return u, nil
}

func lockLinkSession(ctx context.Context, q *db.Queries, userID, sessionID string) error {
	current, err := q.LockSessionForStepUp(ctx, db.LockSessionForStepUpParams{ID: sessionID})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (current.UserID != userID || current.RevokedAt.Valid || !current.ExpiresAt.Time.After(time.Now().UTC())) {
		return apierr.New("UNAUTHENTICATED", "the original session is unavailable")
	}
	return err
}

// LinkExternal is called only for a step-up-approved link challenge. The
// callback carries the original user and session from the host's bound state.
func (s *Service) LinkExternal(ctx context.Context, userID, sessionID string, in ExternalLogin) error {
	identity, err := in.identity()
	if err != nil {
		return err
	}
	if s.CheckExternalSourceTx == nil {
		return apierr.New("UNAVAILABLE", "external sign-in is unavailable")
	}
	return externalConflict(s.Store.InTx(ctx, func(q *db.Queries) error {
		if err := s.CheckExternalSourceTx(ctx, q, in.SourceID, in.Version); err != nil {
			return err
		}
		if _, err := lockExternalUser(ctx, q, userID); err != nil {
			return err
		}
		if err := lockLinkSession(ctx, q, userID, sessionID); err != nil {
			return err
		}
		if err := q.CreateUserExternalIdentity(ctx, db.CreateUserExternalIdentityParams{
			UserID: userID, SourceID: identity.SourceID, Subject: identity.Subject,
		}); err != nil {
			return err
		}
		return audit.Write(ctx, q, "user", userID, "auth.external.link", in.SourceID, "success")
	}))
}

func (s *Service) UnlinkExternal(ctx context.Context, userID, sessionID, sourceID string) error {
	var source pgtype.UUID
	if source.Scan(sourceID) != nil || source.String() != sourceID {
		return apierr.New("invalid_request", "invalid identity source")
	}
	requirement, ok := session.StepUpRequirementFromContext(ctx)
	digest, err := stepup.DigestValue(map[string]string{"id": sourceID})
	if err != nil {
		return err
	}
	if !ok || requirement.SessionID != sessionID || requirement.Operation != "me.providers.unlink" || !bytes.Equal(requirement.Digest, digest) {
		return apierr.New("STEP_UP_REQUIRED", "verify your authenticator before removing a provider")
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockPluginUnlink(ctx); err != nil {
			return err
		}
		u, err := lockExternalUser(ctx, q, userID)
		if err != nil {
			return err
		}
		if err := lockLinkSession(ctx, q, userID, sessionID); err != nil {
			return err
		}
		if err := s.Sessions.ConsumeStepUpTx(ctx, q); err != nil {
			return err
		}
		removed, err := q.DeleteUserExternalIdentity(ctx, db.DeleteUserExternalIdentityParams{UserID: userID, SourceID: source})
		if err != nil {
			return err
		}
		if removed != 1 {
			return apierr.New("NOT_FOUND", "the provider is not linked")
		}
		if u.PasswordHash == "" {
			remaining, err := q.CountActiveExternalSources(ctx, db.CountActiveExternalSourcesParams{UserID: userID, SourceID: source})
			if err != nil {
				return err
			}
			if remaining == 0 {
				return apierr.New("CONFLICT", "link another active sign-in method before removing this provider")
			}
		}
		if err := q.RevokeUserExternalAttempts(ctx, db.RevokeUserExternalAttemptsParams{UserID: nullableText(userID), SourceID: source}); err != nil {
			return err
		}
		if err := q.RevokeUserExternalSessions(ctx, db.RevokeUserExternalSessionsParams{UserID: userID, SourceID: source}); err != nil {
			return err
		}
		return audit.Write(ctx, q, "user", userID, "auth.external.unlink", sourceID, "success")
	})
}
