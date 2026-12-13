package protocol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/member"
	"github.com/evenrel/evenrel/internal/requestinfo"
	"github.com/jackc/pgx/v5"
)

func (h HTTP) bootstrapWorkspace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeError := func(err error) { writeOAuthEndpointError(w, err, "oauth/workspaces/bootstrap") }
	if h.Applications == nil || h.Applications.WorkspaceBootstrap.ApplicationID == "" {
		writeError(apierr.New("access_denied", "workspace bootstrap is unavailable"))
		return
	}
	if len(r.Header.Values("Origin")) > 0 {
		writeError(apierr.New("invalid_request", "workspace bootstrap requires server-side client authentication"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := parseOAuthForm(r); err != nil {
		writeError(err)
		return
	}
	access := r.PostForm.Get("access_token")
	verification := r.PostForm.Get("verification_token")
	workspaceKey := r.PostForm.Get("workspace_key")
	var spaceName string
	if r.PostForm.Has("verification_token") {
		if len(r.PostForm) != 1 || !validBootstrapToken(verification, "ev_") {
			writeError(apierr.New("invalid_request", "supply only a valid verification_token"))
			return
		}
	} else {
		wantFields := 1
		if r.PostForm.Has("workspace_key") {
			wantFields++
			if len(workspaceKey) != 32 || strings.ContainsFunc(workspaceKey, func(c rune) bool {
				return (c < '0' || c > '9') && (c < 'a' || c > 'f')
			}) {
				writeError(apierr.New("invalid_request", "workspace_key must be 32 lowercase hexadecimal characters"))
				return
			}
		}
		if r.PostForm.Has("space_name") {
			wantFields++
			spaceName = strings.TrimSpace(r.PostForm.Get("space_name"))
			if spaceName == "" || len(spaceName) > 128 || !utf8.ValidString(spaceName) || strings.ContainsRune(spaceName, '\x00') {
				writeError(apierr.New("invalid_request", "space_name must be a valid Space name of 1 to 128 bytes"))
				return
			}
		}
		if len(r.PostForm) != wantFields || !validBootstrapToken(access, userInfoPrefix) {
			writeError(apierr.New("invalid_request", "supply a valid access_token with optional workspace_key and space_name"))
			return
		}
	}
	credentials, err := oauthClientCredentials(r, true)
	if err != nil {
		writeError(err)
		return
	}
	if credentials.method != "client_secret_basic" {
		writeError(apierr.New("invalid_client", "workspace bootstrap requires client_secret_basic"))
		return
	}
	var result application.WorkspaceBootstrapResult
	if verification != "" {
		result, err = h.verifyEmailAndBootstrapWorkspace(r.Context(), credentials, verification)
	} else {
		result, err = h.authorizedWorkspaceBootstrap(r.Context(), credentials, sha256.Sum256([]byte(access)), workspaceKey, spaceName)
	}
	if err != nil {
		writeError(err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func validBootstrapToken(raw, prefix string) bool {
	if len(raw) != len(prefix)+43 || !strings.HasPrefix(raw, prefix) {
		return false
	}
	value, err := base64.RawURLEncoding.Strict().DecodeString(raw[len(prefix):])
	return err == nil && len(value) == sha256.Size
}

func (h HTTP) authenticateWorkspaceBootstrapClientTx(ctx context.Context, q *db.Queries, credentials clientCredentials) (application.OAuthClient, error) {
	client, err := h.Applications.AuthenticateOAuthClientMethodTx(ctx, q, credentials.id, credentials.secret.Value(), credentials.method)
	if err != nil {
		return application.OAuthClient{}, err
	}
	if !h.Applications.WorkspaceBootstrap.AllowsClient(client) {
		return application.OAuthClient{}, apierr.New("invalid_client", "client is not authorized for workspace bootstrap")
	}
	return client, nil
}

func (h HTTP) authorizedWorkspaceBootstrap(ctx context.Context, credentials clientCredentials, tokenHash [32]byte, workspaceKey, spaceName string) (application.WorkspaceBootstrapResult, error) {
	var result application.WorkspaceBootstrapResult
	err := h.Applications.Store.InTx(ctx, func(q *db.Queries) error {
		client, err := h.authenticateWorkspaceBootstrapClientTx(ctx, q, credentials)
		if err != nil {
			return err
		}
		ref, err := q.GetWorkspaceBootstrapSession(ctx, db.GetWorkspaceBootstrapSessionParams{ApplicationID: client.ID, TokenHash: tokenHash[:]})
		if err != nil {
			return workspaceSessionError(err)
		}
		// Follow the principal revocation lock order before rereading the live token.
		if _, err := q.LockUserForAuthorization(ctx, db.LockUserForAuthorizationParams{ID: ref.UserID}); err != nil {
			return workspaceSessionError(err)
		}
		if err := member.LockChainsTx(ctx, q, ref.MemberID.String); err != nil {
			return err
		}
		if _, err := q.LockSessionForStepUp(ctx, db.LockSessionForStepUpParams{ID: ref.SessionID}); err != nil {
			return workspaceSessionError(err)
		}
		params := db.LockWorkspaceBootstrapTokenParams{ApplicationID: client.ID, TokenHash: tokenHash[:]}
		live, err := q.LockWorkspaceBootstrapToken(ctx, params)
		if err != nil {
			return workspaceSessionError(err)
		}
		if !live.EmailVerifiedAt.Valid || !slices.Contains(strings.Fields(live.Scope), application.WorkspaceBootstrapScope) {
			return apierr.New("access_denied", "workspace bootstrap requires a verified email and consent")
		}
		result, err = h.Applications.BootstrapWorkspaceTx(ctx, q, client, live.UserID, workspaceKey, spaceName)
		if err != nil {
			return err
		}
		_, err = q.LockWorkspaceBootstrapToken(ctx, params)
		return workspaceSessionError(err)
	})
	if err != nil {
		return application.WorkspaceBootstrapResult{}, err
	}
	return result, nil
}

func (h HTTP) verifyEmailAndBootstrapWorkspace(ctx context.Context, credentials clientCredentials, token string) (application.WorkspaceBootstrapResult, error) {
	if !h.Applications.WorkspaceBootstrap.VerifyEmail || h.Accounts == nil {
		return application.WorkspaceBootstrapResult{}, apierr.New("access_denied", "email verification workspace bootstrap is unavailable")
	}
	// Rate limit effects are committed independently of verification success.
	// Authenticate before touching those limits, then recheck the client under lock.
	if err := h.Applications.Store.InTx(ctx, func(q *db.Queries) error {
		_, err := h.authenticateWorkspaceBootstrapClientTx(ctx, q, credentials)
		return err
	}); err != nil {
		return application.WorkspaceBootstrapResult{}, err
	}
	verification, err := h.Accounts.PrepareEmailVerification(ctx, token, requestinfo.ClientIP(ctx))
	if err != nil {
		return application.WorkspaceBootstrapResult{}, err
	}
	var result application.WorkspaceBootstrapResult
	err = h.Applications.Store.InTx(ctx, func(q *db.Queries) error {
		client, err := h.authenticateWorkspaceBootstrapClientTx(ctx, q, credentials)
		if err != nil {
			return err
		}
		userID, err := h.Accounts.VerifyEmailTx(ctx, q, verification)
		if err != nil {
			return err
		}
		result, err = h.Applications.BootstrapWorkspaceTx(ctx, q, client, userID, "", "")
		return err
	})
	if err != nil {
		return application.WorkspaceBootstrapResult{}, err
	}
	return result, nil
}

func workspaceSessionError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.New("invalid_token", "the workspace bootstrap session is invalid or expired")
	}
	return err
}
