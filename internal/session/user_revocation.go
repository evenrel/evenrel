package session

import (
	"context"
	"errors"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/jackc/pgx/v5"
)

func (s *Service) LogoutAuthenticated(ctx context.Context, token string, hint security.Claims, all bool) error {
	action := "auth.session.logout"
	if all {
		action = "auth.session.logout_all"
	}
	return s.revokeAuthenticated(ctx, token, hint, hint.SessionID, all, action)
}

func (s *Service) RevokeUserSessionAuthenticated(ctx context.Context, token string, hint security.Claims, sessionID string) error {
	return s.revokeAuthenticated(ctx, token, hint, sessionID, false, "auth.session.revoke")
}

func (s *Service) revokeAuthenticated(ctx context.Context, token string, hint security.Claims, targetID string, all bool, action string) error {
	unauthenticated := apierr.New("UNAUTHENTICATED", "The access token is invalid.")
	if hint.Type != "user" || hint.Subject == "" || hint.SessionID == "" {
		return unauthenticated
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		// Use the same account, member, session order as refresh and offboarding.
		if _, err := q.LockUserForAuthorization(ctx, db.LockUserForAuthorizationParams{ID: hint.Subject}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return unauthenticated
			}
			return err
		}
		current, err := q.GetSession(ctx, db.GetSessionParams{ID: hint.SessionID})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && current.UserID != hint.Subject {
			return unauthenticated
		}
		if err != nil {
			return err
		}
		if _, err := q.LockRefreshMembers(ctx, db.LockRefreshMembersParams{
			UserID: hint.Subject, MemberIds: []string{current.MemberID.String, current.SsoMemberID.String},
		}); err != nil {
			return err
		}
		if _, err := q.LockSessionForRefresh(ctx, db.LockSessionForRefreshParams{ID: hint.SessionID}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return unauthenticated
			}
			return err
		}
		if s.SpaceSignInPolicy != nil && hint.SpaceID != "" {
			user, active, err := activeSessionUser(ctx, q, hint.Subject)
			if err != nil {
				return err
			}
			if !active {
				return unauthenticated
			}
			allowed, err := s.SpaceSignInPolicy.AllowsSpaceSessionTx(ctx, q, user.EmailNormalized, hint.SpaceID, current.SsoConnectionID.String)
			if err != nil {
				return err
			}
			if !allowed {
				return unauthenticated
			}
		}
		claims, active, err := s.IntrospectTx(ctx, q, token, security.DefaultApplicationAudience)
		if err != nil {
			return err
		}
		if !active || claims.Type != "user" || claims.Subject != hint.Subject || claims.SessionID != hint.SessionID {
			return unauthenticated
		}

		resource := audit.Resource{Type: "session", ID: targetID}
		if all {
			resource = audit.Resource{Type: "user", ID: claims.Subject}
			if err := q.RevokeUserSessions(ctx, db.RevokeUserSessionsParams{UserID: claims.Subject}); err != nil {
				return err
			}
			if err := q.RevokeUserRefreshTokens(ctx, db.RevokeUserRefreshTokensParams{UserID: claims.Subject}); err != nil {
				return err
			}
		} else {
			target, err := q.GetSession(ctx, db.GetSessionParams{ID: targetID})
			if errors.Is(err, pgx.ErrNoRows) || err == nil && target.UserID != claims.Subject {
				return apierr.New("NOT_FOUND", "session was not found")
			}
			if err != nil {
				return err
			}
			if err := q.RevokeUserSession(ctx, db.RevokeUserSessionParams{ID: targetID, UserID: claims.Subject}); err != nil {
				return err
			}
			if err := q.RevokeSessionRefreshTokens(ctx, db.RevokeSessionRefreshTokensParams{SessionID: targetID}); err != nil {
				return err
			}
		}
		if err := audit.WriteAccountSessionEvent(ctx, q, audit.SecurityEvent{
			ActorType: "user", ActorID: claims.Subject, UserID: claims.Subject, MemberID: claims.MemberID,
			CredentialType: "user_access_token", Action: action, Outcome: "success", Resource: resource,
			Metadata: map[string]string{"actor_session_id": claims.SessionID},
		}); err != nil {
			return err
		}
		// The target or audit write can wait after the initial identity check.
		// Check the original session snapshot because logout may have just
		// revoked that row in this transaction.
		signer, err := s.CurrentSigner(ctx, q)
		if err != nil {
			return err
		}
		fresh, err := signer.Verify(token, time.Now().UTC(), security.DefaultApplicationAudience)
		if err != nil || fresh.Type != "user" || fresh.Subject != current.UserID ||
			fresh.SessionID != current.ID || fresh.MemberID != current.MemberID.String {
			return unauthenticated
		}
		spaceID, active, err := s.onlineUserSessionSpace(ctx, q, current)
		if err != nil {
			return err
		}
		if !active || fresh.SpaceID != spaceID {
			return unauthenticated
		}
		return nil
	})
}
