package application

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/jackc/pgx/v5"
)

const WorkspaceBootstrapScope = "workspace_bootstrap"

type WorkspaceBootstrapPolicy struct {
	ApplicationID    string
	OwnerPermissions []string
	VerifyEmail      bool
	AdditionalLimit  int
}

func (p WorkspaceBootstrapPolicy) AllowsClient(client OAuthClient) bool {
	return p.ApplicationID != "" && len(p.OwnerPermissions) > 0 && p.ApplicationID == client.ID &&
		client.HumanOIDCEnabled && client.Visibility == "public" && client.TokenEndpointAuthMethod == "client_secret_basic"
}

type WorkspaceBootstrapResult struct {
	UserID       string `json:"user_id"`
	SpaceID      string `json:"space_id"`
	MemberID     string `json:"member_id"`
	WorkspaceKey string `json:"workspace_key,omitempty"`
	SpaceName    string `json:"space_name,omitempty"`
}

// BootstrapWorkspaceTx provisions a Space from the deployment policy after the
// caller has authenticated the configured client and locked the verified user.
func (s *Service) BootstrapWorkspaceTx(ctx context.Context, q *db.Queries, client OAuthClient, userID, workspaceKey, spaceName string) (WorkspaceBootstrapResult, error) {
	if !s.WorkspaceBootstrap.AllowsClient(client) {
		return WorkspaceBootstrapResult{}, apierr.New("invalid_client", "client is not authorized for workspace bootstrap")
	}
	if workspaceKey != "" && s.WorkspaceBootstrap.AdditionalLimit <= 0 {
		return WorkspaceBootstrapResult{}, apierr.New("access_denied", "additional workspace bootstrap is unavailable")
	}
	previous, err := q.GetWorkspaceBootstrap(ctx, db.GetWorkspaceBootstrapParams{
		ApplicationID: client.ID, UserID: userID, WorkspaceKey: workspaceKey,
	})
	if err == nil {
		if !previous.Active {
			return WorkspaceBootstrapResult{}, apierr.New("access_denied", "the workspace membership or installation is no longer active")
		}
		result := WorkspaceBootstrapResult{UserID: userID, SpaceID: previous.SpaceID, MemberID: previous.MemberID, WorkspaceKey: workspaceKey}
		if spaceName != "" {
			space, err := q.GetSpace(ctx, db.GetSpaceParams{ID: previous.SpaceID})
			if err != nil {
				return WorkspaceBootstrapResult{}, err
			}
			result.SpaceName = space.Name
		}
		return result, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return WorkspaceBootstrapResult{}, err
	}

	name := "Personal"
	if workspaceKey != "" {
		count, err := q.CountAdditionalWorkspaceBootstraps(ctx, db.CountAdditionalWorkspaceBootstrapsParams{ApplicationID: client.ID, UserID: userID})
		if err != nil {
			return WorkspaceBootstrapResult{}, err
		}
		if count >= int64(s.WorkspaceBootstrap.AdditionalLimit) {
			return WorkspaceBootstrapResult{}, apierr.New("access_denied", "additional workspace bootstrap limit reached")
		}
		name = "Workspace"
	}
	if spaceName != "" {
		name = spaceName
	}
	space, member, err := s.Authorization.CreateBootstrapSpaceTx(ctx, q, userID, client.ID, name, s.WorkspaceBootstrap.OwnerPermissions)
	if err != nil {
		return WorkspaceBootstrapResult{}, err
	}
	installation, err := installWorkspaceApplicationTx(ctx, q, client.ID, space.ID)
	if err != nil {
		return WorkspaceBootstrapResult{}, err
	}
	if err := q.CreateWorkspaceBootstrap(ctx, db.CreateWorkspaceBootstrapParams{
		ApplicationID: client.ID, UserID: userID, SpaceID: space.ID, MemberID: member.ID, InstallationID: installation.ID,
		WorkspaceKey: workspaceKey,
	}); err != nil {
		return WorkspaceBootstrapResult{}, err
	}
	if err := audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{
		ActorType: "human", ActorID: userID, UserID: userID, MemberID: member.ID, ApplicationID: client.ID,
		Action: "workspace.bootstrap", Outcome: "success", CredentialType: "oidc_workspace_bootstrap",
		Resource: audit.Resource{Type: "space", ID: space.ID, SpaceID: space.ID},
		Metadata: map[string]string{"installation_id": installation.ID},
	}); err != nil {
		return WorkspaceBootstrapResult{}, err
	}
	return WorkspaceBootstrapResult{UserID: userID, SpaceID: space.ID, MemberID: member.ID, WorkspaceKey: workspaceKey, SpaceName: spaceName}, nil
}

func installWorkspaceApplicationTx(ctx context.Context, q *db.Queries, applicationID, spaceID string) (db.ApplicationInstallation, error) {
	const decisionPermission = "auth.authz:check"
	unavailable := apierr.New("temporarily_unavailable", "workspace application installation is unavailable")
	app, err := q.GetApplicationForInstall(ctx, db.GetApplicationForInstallParams{ApplicationID: applicationID, TargetSpaceID: spaceID})
	if errors.Is(err, pgx.ErrNoRows) {
		return db.ApplicationInstallation{}, unavailable
	}
	if err != nil {
		return db.ApplicationInstallation{}, err
	}
	var manifest []string
	if err := json.Unmarshal(app.ManifestPermissions, &manifest); err != nil {
		return db.ApplicationInstallation{}, err
	}
	if !slices.Contains(manifest, decisionPermission) {
		return db.ApplicationInstallation{}, unavailable
	}
	permission, err := q.GetPermissionByKey(ctx, db.GetPermissionByKeyParams{Key: decisionPermission})
	if err != nil {
		return db.ApplicationInstallation{}, err
	}
	var kinds []string
	if err := json.Unmarshal(permission.PrincipalKinds, &kinds); err != nil {
		return db.ApplicationInstallation{}, err
	}
	if permission.Status != "active" || !slices.Contains(kinds, "application") {
		return db.ApplicationInstallation{}, unavailable
	}
	params := db.CreateApplicationInstallationParams{
		ID: string(ids.New[ids.InstallationID]("ins")), ApplicationID: applicationID, SpaceID: spaceID,
		MemberID: string(ids.New[ids.MemberID]("mem")), RoleID: string(ids.New[ids.RoleID]("rol")), Scope: "space",
		ApprovedPermissions: []byte(`["auth.authz:check"]`),
	}
	if err := createInstallationAuthorityTx(ctx, q, params, app.Name, "system", []string{permission.ID}); err != nil {
		return db.ApplicationInstallation{}, err
	}
	return q.CreateApplicationInstallation(ctx, params)
}
