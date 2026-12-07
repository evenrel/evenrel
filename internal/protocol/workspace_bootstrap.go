package protocol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/plystra/auth/internal/apierr"
	"github.com/plystra/auth/internal/application"
	"github.com/plystra/auth/internal/db"
	"github.com/plystra/auth/internal/member"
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
	if len(r.PostForm) != 1 || len(access) != len(userInfoPrefix)+43 || !strings.HasPrefix(access, userInfoPrefix) {
		writeError(apierr.New("invalid_request", "supply one access_token in the form body"))
		return
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(access[len(userInfoPrefix):]); err != nil {
		writeError(apierr.New("invalid_request", "the access_token syntax is invalid"))
		return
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
	result, err := h.authorizedWorkspaceBootstrap(r.Context(), credentials, sha256.Sum256([]byte(access)))
	if err != nil {
		writeError(err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h HTTP) authorizedWorkspaceBootstrap(ctx context.Context, credentials clientCredentials, tokenHash [32]byte) (application.WorkspaceBootstrapResult, error) {
	var result application.WorkspaceBootstrapResult
	err := h.Applications.Store.InTx(ctx, func(q *db.Queries) error {
		client, err := h.Applications.AuthenticateOAuthClientMethodTx(ctx, q, credentials.id, credentials.secret.Value(), credentials.method)
		if err != nil {
			return err
		}
		if !h.Applications.WorkspaceBootstrap.AllowsClient(client) {
			return apierr.New("invalid_client", "client is not authorized for workspace bootstrap")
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
		result, err = h.Applications.BootstrapWorkspaceTx(ctx, q, client, live.UserID)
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

func workspaceSessionError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.New("invalid_token", "the workspace bootstrap session is invalid or expired")
	}
	return err
}
