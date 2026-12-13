package application

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/stepup"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type Installation struct {
	ID                  string    `json:"id"`
	ApplicationID       string    `json:"application_id"`
	ApplicationName     string    `json:"application_name"`
	SpaceID             string    `json:"space_id"`
	MemberID            string    `json:"member_id"`
	Scope               string    `json:"scope"`
	AnchorGroupID       string    `json:"anchor_group_id,omitempty"`
	ApprovedPermissions []string  `json:"approved_permissions"`
	Status              string    `json:"status"`
	CreatedAt           time.Time `json:"created_at"`
}

type InstallationReview struct {
	Installation
	ApprovablePermissions []string `json:"approvable_permissions" nullable:"false" doc:"Published permissions not yet approved for this installation. Approval requires authority over the entire delta."`
	ManifestETag          string   `json:"manifest_etag" doc:"Quoted strong ETag for this installation's published and approved permissions. Send unchanged as If-Match when approving."`
	ResumeETag            string   `json:"resume_etag,omitempty" doc:"Only present while suspended. Send unchanged as If-Match to resume without approving new permissions."`
}

type InstallableApplication struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Visibility          string   `json:"visibility" enum:"private,public"`
	ManifestPermissions []string `json:"manifest_permissions" nullable:"false" doc:"Complete published permissions requested by a new installation."`
	ManifestETag        string   `json:"manifest_etag" doc:"Quoted strong ETag bound to this application, target Space, scope, group and published manifest. Send unchanged as If-Match when installing."`
}

func ValidateInstallationTarget(scope, anchorGroupID string) error {
	if scope != "space" && scope != "space_tree" && scope != "group" && scope != "group_tree" {
		return apierr.New("VALIDATION_FAILED", "installation scope is invalid")
	}
	if (scope == "group" || scope == "group_tree") != (anchorGroupID != "") {
		return apierr.New("VALIDATION_FAILED", "anchor_group_id is required only for group and group_tree installations")
	}
	return nil
}

func (s *Service) ListInstallable(ctx context.Context, actorMemberID, spaceID, scope, anchorGroupID string) ([]InstallableApplication, error) {
	if s == nil || s.Store == nil || s.Authorization == nil {
		return nil, apierr.New("UNAVAILABLE", "application listing is unavailable")
	}
	if err := ValidateInstallationTarget(scope, anchorGroupID); err != nil {
		return nil, err
	}
	var applications []InstallableApplication
	err := s.Store.InTx(ctx, func(q *db.Queries) error {
		decision, err := s.Authorization.CheckNodeTx(ctx, q, authorization.CheckRequest{
			MemberID: actorMemberID, Permission: "auth.applications:manage", ResourceSpace: spaceID, ResourceGroup: anchorGroupID,
		})
		if err != nil {
			return err
		}
		if decision.Effect != engine.Allow {
			return &apierr.Error{Code: decision.Code, Message: "The authorization engine denied this operation."}
		}
		rows, err := q.ListInstallableApplications(ctx, db.ListInstallableApplicationsParams{TargetSpaceID: spaceID, NewScope: scope})
		if err != nil {
			return err
		}
		applications = make([]InstallableApplication, 0, len(rows))
		for _, row := range rows {
			var manifest []string
			if err := json.Unmarshal(row.ManifestPermissions, &manifest); err != nil {
				return err
			}
			tag, err := manifestETag(Installation{ApplicationID: row.ID, SpaceID: spaceID, Scope: scope, AnchorGroupID: anchorGroupID}, manifest)
			if err != nil {
				return err
			}
			applications = append(applications, InstallableApplication{
				ID: row.ID, Name: row.Name, Visibility: row.Visibility, ManifestPermissions: manifest, ManifestETag: tag,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return applications, nil
}

// InstallSpace grants the entire current manifest to one new
// application member. The installer must cover the positive authority delta.
func (s *Service) InstallSpace(ctx context.Context, actorMemberID, applicationID, spaceID string) (Installation, error) {
	return s.Install(ctx, actorMemberID, applicationID, spaceID, "space", "")
}

func (s *Service) Install(ctx context.Context, actorMemberID, applicationID, spaceID, scope, anchorGroupID string) (Installation, error) {
	return s.InstallIfMatch(ctx, actorMemberID, applicationID, spaceID, scope, anchorGroupID, nil)
}

func (s *Service) InstallIfMatch(ctx context.Context, actorMemberID, applicationID, spaceID, scope, anchorGroupID string, ifMatch *string) (Installation, error) {
	if s == nil || s.Store == nil || s.Authorization == nil {
		return Installation{}, apierr.New("UNAVAILABLE", "application installation is unavailable")
	}
	if err := ValidateInstallationTarget(scope, anchorGroupID); err != nil {
		return Installation{}, err
	}
	var out Installation
	err := s.Store.InTx(ctx, func(q *db.Queries) error {
		app, err := q.GetApplicationForInstall(ctx, db.GetApplicationForInstallParams{
			ApplicationID: applicationID, TargetSpaceID: spaceID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("NOT_FOUND", "installable application was not found")
		}
		if err != nil {
			return err
		}
		decision, err := s.Authorization.CheckNodeTx(ctx, q, authorization.CheckRequest{
			MemberID: actorMemberID, Permission: "auth.applications:manage", ResourceSpace: spaceID, ResourceGroup: anchorGroupID,
		})
		if err != nil {
			return err
		}
		if decision.Effect != engine.Allow {
			return &apierr.Error{Code: decision.Code, Message: "The authorization engine denied this operation."}
		}
		overlaps, err := q.HasOverlappingApplicationInstallation(ctx, db.HasOverlappingApplicationInstallationParams{
			ApplicationID: applicationID, TargetSpaceID: spaceID, NewScope: scope,
		})
		if err != nil {
			return err
		}
		if overlaps {
			return apierr.New("CONFLICT", "application installation overlaps an existing installation")
		}
		var manifest []string
		if err := json.Unmarshal(app.ManifestPermissions, &manifest); err != nil {
			return err
		}
		if ifMatch != nil {
			tag, err := manifestETag(Installation{ApplicationID: app.ID, SpaceID: spaceID, Scope: scope, AnchorGroupID: anchorGroupID}, manifest)
			if err != nil {
				return err
			}
			if *ifMatch != tag {
				return apierr.New("PRECONDITION_FAILED", "Reload the installable applications and review the current permissions before installing.")
			}
		}
		if len(manifest) == 0 {
			return apierr.New("VALIDATION_FAILED", "application manifest is empty")
		}
		catalogIDs := make([]string, 0, len(manifest))
		for _, key := range manifest {
			permission, err := q.GetPermissionByKey(ctx, db.GetPermissionByKeyParams{Key: key})
			if errors.Is(err, pgx.ErrNoRows) {
				return &apierr.Error{Code: "AUTHORITY_DELTA_NOT_COVERED", Message: "The application manifest contains an unknown permission.", Details: map[string]string{"permission": key}}
			}
			if err != nil {
				return err
			}
			var kinds []string
			if err := json.Unmarshal(permission.PrincipalKinds, &kinds); err != nil {
				return err
			}
			if permission.Status != "active" || !slices.Contains(kinds, "application") {
				return &apierr.Error{Code: "AUTHORITY_DELTA_NOT_COVERED", Message: "The application cannot receive a manifest permission.", Details: map[string]string{"permission": key}}
			}
			catalogIDs = append(catalogIDs, permission.ID)
		}
		if _, required := stepup.RequirementFromContext(ctx); required {
			if s.StepUp == nil {
				return apierr.New("UNAVAILABLE", "step-up authentication is unavailable")
			}
			if err := s.StepUp.ConsumeStepUpTx(ctx, q); err != nil {
				return err
			}
		}
		memberID := string(ids.New[ids.MemberID]("mem"))
		params := db.CreateApplicationInstallationParams{
			ID: string(ids.New[ids.InstallationID]("ins")), ApplicationID: applicationID, SpaceID: spaceID,
			MemberID: memberID, RoleID: string(ids.New[ids.RoleID]("rol")), Scope: scope,
			AnchorGroupID:       pgtype.Text{String: anchorGroupID, Valid: anchorGroupID != ""},
			ApprovedPermissions: app.ManifestPermissions, InstalledBy: pgtype.Text{String: actorMemberID, Valid: true},
		}
		if err := createInstallationAuthorityTx(ctx, q, params, app.Name, actorMemberID, catalogIDs); err != nil {
			return err
		}
		if err := s.Authorization.CoverApplicationManifestTx(ctx, q, actorMemberID, memberID, spaceID, scope, anchorGroupID, manifest); err != nil {
			return err
		}
		row, err := q.CreateApplicationInstallation(ctx, params)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return apierr.New("CONFLICT", "application is already installed in this Space")
			}
			return err
		}
		if err := writeInstallationAuditTx(ctx, q, actorMemberID, row.MemberID, applicationID, spaceID, anchorGroupID, row.ID, "application.install"); err != nil {
			return err
		}
		out = Installation{ID: row.ID, ApplicationID: row.ApplicationID, ApplicationName: app.Name,
			SpaceID: row.SpaceID, MemberID: row.MemberID, Scope: row.Scope, AnchorGroupID: row.AnchorGroupID.String,
			ApprovedPermissions: manifest, Status: row.Status, CreatedAt: row.CreatedAt.Time}
		return nil
	})
	return out, err
}

// createInstallationAuthorityTx materializes an installation's already
// approved permissions. Callers establish authority before committing it.
func createInstallationAuthorityTx(ctx context.Context, q *db.Queries, params db.CreateApplicationInstallationParams, title, grantedBy string, catalogIDs []string) error {
	if _, err := q.CreateMemberWithPolicy(ctx, db.CreateMemberWithPolicyParams{
		ID: params.MemberID, SpaceID: params.SpaceID, Name: title, Type: "application", BindingPolicy: "single",
	}); err != nil {
		return err
	}
	if _, err := q.CreateRole(ctx, db.CreateRoleParams{
		ID: params.RoleID, SpaceID: params.SpaceID, Name: "application:" + params.ID,
		Description: "System-managed installation manifest", Managed: true,
	}); err != nil {
		return err
	}
	for _, permissionID := range catalogIDs {
		if err := q.GrantRolePermission(ctx, db.GrantRolePermissionParams{RoleID: params.RoleID, PermissionID: permissionID}); err != nil {
			return err
		}
	}
	_, err := q.CreateGrant(ctx, db.CreateGrantParams{
		ID: string(ids.New[ids.GrantID]("grt")), SpaceID: params.SpaceID,
		RoleID:          pgtype.Text{String: params.RoleID, Valid: true},
		GranteeMemberID: pgtype.Text{String: params.MemberID, Valid: true},
		Scope:           params.Scope, AnchorSpaceID: pgtype.Text{String: params.SpaceID, Valid: !params.AnchorGroupID.Valid},
		AnchorGroupID: params.AnchorGroupID, GrantedBy: grantedBy,
	})
	return err
}

func (s *Service) ListInstallations(ctx context.Context, actorMemberID, spaceID string) ([]InstallationReview, error) {
	if s == nil || s.Store == nil || s.Authorization == nil {
		return nil, apierr.New("UNAVAILABLE", "application installations are unavailable")
	}
	var installations []InstallationReview
	err := s.Store.InTx(ctx, func(q *db.Queries) error {
		decision, err := s.Authorization.CheckNodeTx(ctx, q, authorization.CheckRequest{
			MemberID: actorMemberID, Permission: "auth.members:read", ResourceSpace: spaceID,
		})
		if err != nil {
			return err
		}
		if decision.Effect != engine.Allow {
			return &apierr.Error{Code: decision.Code, Message: "The authorization engine denied this operation."}
		}
		rows, err := q.ListApplicationInstallationsInSpace(ctx, db.ListApplicationInstallationsInSpaceParams{SpaceID: spaceID})
		if err != nil {
			return err
		}
		installations = make([]InstallationReview, 0, len(rows))
		for _, row := range rows {
			var permissions, manifest []string
			if err := json.Unmarshal(row.ApprovedPermissions, &permissions); err != nil {
				return err
			}
			if err := json.Unmarshal(row.PublishedManifest, &manifest); err != nil {
				return err
			}
			installation := Installation{ID: row.ID, ApplicationID: row.ApplicationID,
				ApplicationName: row.ApplicationName, SpaceID: row.SpaceID, MemberID: row.MemberID,
				Scope: row.Scope, AnchorGroupID: row.AnchorGroupID.String, ApprovedPermissions: permissions, Status: row.Status, CreatedAt: row.CreatedAt.Time}
			review, err := installationReview(installation, manifest)
			if err != nil {
				return err
			}
			installations = append(installations, review)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return installations, nil
}

func (s *Service) InstallationTarget(ctx context.Context, installationID string) (string, string, error) {
	if s == nil || s.Store == nil {
		return "", "", apierr.New("UNAVAILABLE", "application installations are unavailable")
	}
	target, err := s.Store.Queries().GetInstallationTarget(ctx, db.GetInstallationTargetParams{InstallationID: installationID})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", apierr.New("NOT_FOUND", "installation was not found")
	}
	return target.SpaceID, target.AnchorGroupID.String, err
}

func (s *Service) ChangeInstallationStatus(ctx context.Context, actorMemberID, spaceID, installationID, action string) (Installation, error) {
	return s.ChangeInstallationStatusIfMatch(ctx, actorMemberID, spaceID, installationID, action, nil)
}

func (s *Service) ChangeInstallationStatusIfMatch(ctx context.Context, actorMemberID, spaceID, installationID, action string, ifMatch *string) (Installation, error) {
	if ifMatch != nil && action != "resume" {
		return Installation{}, apierr.New("VALIDATION_FAILED", "conditional installation status changes require resume")
	}
	if s == nil || s.Store == nil || s.Authorization == nil {
		return Installation{}, apierr.New("UNAVAILABLE", "application installations are unavailable")
	}
	var desiredStatus string
	switch action {
	case "suspend":
		desiredStatus = "suspended"
	case "resume":
		desiredStatus = "active"
	case "uninstall":
		desiredStatus = "uninstalled"
	default:
		return Installation{}, apierr.New("VALIDATION_FAILED", "installation action is invalid")
	}
	var out Installation
	err := s.Store.InTx(ctx, func(q *db.Queries) error {
		identity, err := q.GetInstallationApplicationIdentity(ctx, db.GetInstallationApplicationIdentityParams{InstallationID: installationID})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && identity.SpaceID != spaceID) {
			return apierr.New("NOT_FOUND", "installation was not found in this Space")
		}
		if err != nil {
			return err
		}
		app, err := q.LockApplicationForUpdate(ctx, db.LockApplicationForUpdateParams{ApplicationID: identity.ApplicationID})
		if err != nil {
			return err
		}
		row, err := q.LockInstallationForLifecycle(ctx, db.LockInstallationForLifecycleParams{
			InstallationID: installationID, SpaceID: spaceID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("NOT_FOUND", "installation was not found in this Space")
		}
		if err != nil {
			return err
		}
		decision, err := s.Authorization.CheckNodeTx(ctx, q, authorization.CheckRequest{
			MemberID: actorMemberID, Permission: "auth.applications:manage", ResourceSpace: row.SpaceID, ResourceGroup: row.AnchorGroupID.String,
		})
		if err != nil {
			return err
		}
		if decision.Effect != engine.Allow {
			return &apierr.Error{Code: decision.Code, Message: "The authorization engine denied this operation."}
		}
		if row.Status == "uninstalled" && action != "uninstall" {
			return apierr.New("NOT_FOUND", "installation was not found")
		}
		if action == "resume" {
			if row.ApplicationStatus != "active" || app.Visibility == "public" && app.ReviewStatus != "approved" {
				return apierr.New("CONFLICT", "application is not active")
			}
			var manifest []string
			if err := json.Unmarshal(app.ManifestPermissions, &manifest); err != nil {
				return err
			}
			if _, err := reviewLockedInstallation(row, manifest, ifMatch, true); err != nil {
				return err
			}
			if row.Status == "active" && row.MemberStatus == "active" {
				return installationResult(row, row.Status, &out)
			}
			if row.Status != "suspended" || row.MemberStatus != "suspended" {
				return apierr.New("CONFLICT", "installation member state is inconsistent")
			}
		}
		if action == "suspend" {
			if row.MemberStatus == "removed" {
				return apierr.New("CONFLICT", "installation member was removed")
			}
			if row.Status == "suspended" && row.MemberStatus == "suspended" {
				return installationResult(row, row.Status, &out)
			}
		}
		if action == "uninstall" && row.Status == "uninstalled" && row.MemberStatus == "removed" {
			return installationResult(row, row.Status, &out)
		}
		memberStatus := desiredStatus
		if action == "uninstall" {
			memberStatus = "removed"
		}
		updated, err := q.SetInstallationMemberStatus(ctx, db.SetInstallationMemberStatusParams{
			MemberID: row.MemberID, NewStatus: memberStatus,
		})
		if err != nil {
			return err
		}
		if row.MemberStatus != memberStatus && updated != 1 {
			return apierr.New("CONFLICT", "installation member state changed concurrently")
		}
		if row.Status != desiredStatus {
			updated, err = q.SetInstallationLifecycleStatus(ctx, db.SetInstallationLifecycleStatusParams{
				InstallationID: installationID, PreviousStatus: row.Status, NewStatus: desiredStatus,
			})
			if err != nil {
				return err
			}
			if updated != 1 {
				return apierr.New("CONFLICT", "installation state changed concurrently")
			}
		}
		if action == "resume" {
			if err := s.Authorization.CoverApplicationInstallationTx(ctx, q, actorMemberID, row.MemberID, row.SpaceID); err != nil {
				return err
			}
		}
		if err := writeInstallationAuditTx(ctx, q, actorMemberID, row.MemberID, row.ApplicationID, row.SpaceID, row.AnchorGroupID.String, installationID, "application.installation."+action); err != nil {
			return err
		}
		return installationResult(row, desiredStatus, &out)
	})
	return out, err
}

func installationResult(row db.LockInstallationForLifecycleRow, status string, out *Installation) error {
	var permissions []string
	if err := json.Unmarshal(row.ApprovedPermissions, &permissions); err != nil {
		return err
	}
	*out = Installation{
		ID: row.ID, ApplicationID: row.ApplicationID, ApplicationName: row.ApplicationName,
		SpaceID: row.SpaceID, MemberID: row.MemberID, Scope: row.Scope, AnchorGroupID: row.AnchorGroupID.String,
		ApprovedPermissions: permissions, Status: status, CreatedAt: row.CreatedAt.Time,
	}
	return nil
}

func writeInstallationAuditTx(ctx context.Context, q *db.Queries, actorMemberID, memberID, applicationID, spaceID, groupID, installationID, action string) error {
	return audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{
		ActorType: "member", ActorID: actorMemberID, MemberID: actorMemberID, ApplicationID: applicationID,
		Action: action, Outcome: "success",
		Resource: audit.Resource{Type: "installation", ID: installationID, SpaceID: spaceID, GroupID: groupID},
		Metadata: map[string]string{"installation_member_id": memberID},
	})
}
