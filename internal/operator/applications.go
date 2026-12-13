package operator

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/member"
	"github.com/jackc/pgx/v5"
)

type PublicApplicationReview struct {
	ID                         string    `json:"id"`
	SpaceID                    string    `json:"space_id"`
	Name                       string    `json:"name"`
	ClientID                   string    `json:"client_id"`
	RedirectURIs               []string  `json:"redirect_uris"`
	ManifestPermissions        []string  `json:"manifest_permissions"`
	PendingManifestPermissions []string  `json:"pending_manifest_permissions,omitzero"`
	HumanOIDCEnabled           bool      `json:"human_oidc_enabled"`
	ReviewStatus               string    `json:"review_status"`
	Status                     string    `json:"status"`
	CreatedAt                  time.Time `json:"created_at"`
	ReviewETag                 string    `json:"review_etag"`
}

func (s *Service) ListPublicApplications(ctx context.Context, raw string) ([]PublicApplicationReview, error) {
	var out []PublicApplicationReview
	err := s.Run(ctx, raw, "ops.applications.list", "ops:applications:manage", nil, func(q *db.Queries, _ Session) error {
		rows, err := q.ListPublicApplicationReviews(ctx)
		if err != nil {
			return err
		}
		out = make([]PublicApplicationReview, 0, len(rows))
		for _, row := range rows {
			item, err := publicApplicationReview(row.ID, row.SpaceID, row.Name, row.ClientID,
				row.RedirectUris, row.ManifestPermissions, row.PendingManifestPermissions, row.ReviewStatus, row.Status, row.CreatedAt.Time, row.HumanOidcEnabled)
			if err != nil {
				return err
			}
			out = append(out, item)
		}
		return nil
	})
	return out, err
}

func lockPendingReview(ctx context.Context, q *db.Queries, applicationID string, match *string) (PublicApplicationReview, error) {
	row, err := q.LockPublicApplicationReview(ctx, db.LockPublicApplicationReviewParams{ApplicationID: applicationID})
	if errors.Is(err, pgx.ErrNoRows) {
		return PublicApplicationReview{}, apierr.New("NOT_FOUND", "public application was not found")
	}
	if err != nil {
		return PublicApplicationReview{}, err
	}
	item, err := publicApplicationReview(row.ID, row.SpaceID, row.Name, row.ClientID, row.RedirectUris, row.ManifestPermissions,
		row.PendingManifestPermissions, row.ReviewStatus, row.Status, row.CreatedAt.Time, row.HumanOidcEnabled)
	if err != nil {
		return PublicApplicationReview{}, err
	}
	if match != nil && *match != item.ReviewETag {
		return PublicApplicationReview{}, apierr.New("PRECONDITION_FAILED", "Reload the application and review its current proposal before deciding.")
	}
	if item.PendingManifestPermissions == nil {
		return PublicApplicationReview{}, apierr.New("CONFLICT", "application has no pending manifest review")
	}
	return item, nil
}

func (s *Service) ApprovePublicApplication(ctx context.Context, raw, applicationID string, permissions []string, digest []byte) (PublicApplicationReview, error) {
	return s.ApprovePublicApplicationIfMatch(ctx, raw, applicationID, permissions, digest, nil)
}

func (s *Service) ApprovePublicApplicationIfMatch(ctx context.Context, raw, applicationID string, permissions []string, digest []byte, match *string) (PublicApplicationReview, error) {
	if len(digest) != sha256.Size {
		return PublicApplicationReview{}, apierr.New("STEP_UP_REQUIRED", "Verify MFA for this manifest review.")
	}
	permissions = slices.Clone(permissions)
	if permissions == nil || len(permissions) > 100 {
		return PublicApplicationReview{}, apierr.New("VALIDATION_FAILED", "approved manifest must be an array of up to 100 permissions")
	}
	slices.Sort(permissions)
	for i, key := range permissions {
		if key == "" || strings.TrimSpace(key) != key || (i > 0 && key == permissions[i-1]) {
			return PublicApplicationReview{}, apierr.New("VALIDATION_FAILED", "approved manifest contains an invalid or duplicate permission")
		}
	}
	approved, err := json.Marshal(permissions)
	if err != nil {
		return PublicApplicationReview{}, err
	}
	var out PublicApplicationReview
	err = s.Run(ctx, raw, "ops.applications.approve", "ops:applications:manage", digest, func(q *db.Queries, current Session) error {
		item, err := lockPendingReview(ctx, q, applicationID, match)
		if err != nil {
			return err
		}
		if len(permissions) == 0 && !item.HumanOIDCEnabled {
			return apierr.New("VALIDATION_FAILED", "an empty approved manifest requires human OIDC sign-in")
		}
		previous := item.ManifestPermissions
		for _, key := range permissions {
			if !slices.Contains(item.PendingManifestPermissions, key) {
				return apierr.New("VALIDATION_FAILED", "approved manifest must be a subset of the request")
			}
			permission, err := q.GetPermissionByKey(ctx, db.GetPermissionByKeyParams{Key: key})
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && (permission.Status == "disabled" ||
				permission.Status == "deprecated" && !slices.Contains(previous, key))) {
				return apierr.New("PERMISSION_DISABLED", "approved manifest contains an inactive permission")
			}
			if err != nil {
				return err
			}
			var kinds []string
			if err := json.Unmarshal(permission.PrincipalKinds, &kinds); err != nil {
				return err
			}
			if !slices.Contains(kinds, "application") {
				return apierr.New("VALIDATION_FAILED", "approved manifest contains a permission unavailable to applications")
			}
		}
		if err := application.NarrowManifestAuthorityTx(ctx, q, applicationID, previous, permissions, audit.SecurityEvent{
			ActorType: "operator_session", ActorID: current.UserID, UserID: current.UserID,
		}); err != nil {
			return err
		}
		changed, err := q.ApprovePublicApplicationReview(ctx, db.ApprovePublicApplicationReviewParams{
			ApplicationID: applicationID, ManifestPermissions: approved,
		})
		if err != nil {
			return err
		}
		if changed != 1 {
			return apierr.New("CONFLICT", "application review changed")
		}
		if err := audit.Write(ctx, q, "operator_session", current.UserID, "ops.application.approve", applicationID, "success"); err != nil {
			return err
		}
		out = item
		out.ManifestPermissions = permissions
		out.PendingManifestPermissions = nil
		out.ReviewStatus = "approved"
		return out.setReviewETag()
	})
	return out, err
}

func (s *Service) RejectPublicApplication(ctx context.Context, raw, applicationID string, digest []byte) error {
	return s.RejectPublicApplicationIfMatch(ctx, raw, applicationID, digest, nil)
}

func (s *Service) RejectPublicApplicationIfMatch(ctx context.Context, raw, applicationID string, digest []byte, match *string) error {
	if len(digest) != sha256.Size {
		return apierr.New("STEP_UP_REQUIRED", "Verify MFA for this manifest review.")
	}
	return s.Run(ctx, raw, "ops.applications.reject", "ops:applications:manage", digest, func(q *db.Queries, current Session) error {
		if _, err := lockPendingReview(ctx, q, applicationID, match); err != nil {
			return err
		}
		changed, err := q.RejectPublicApplicationReview(ctx, db.RejectPublicApplicationReviewParams{ApplicationID: applicationID})
		if err != nil {
			return err
		}
		if changed != 1 {
			return apierr.New("CONFLICT", "application review changed")
		}
		return audit.Write(ctx, q, "operator_session", current.UserID, "ops.application.reject", applicationID, "success")
	})
}

// SuspendApplication stops both the OAuth client's delegated identities and
// the application's installation identities across every customer Space.
func (s *Service) SuspendApplication(ctx context.Context, raw, applicationID string, digest []byte) error {
	if len(digest) != sha256.Size {
		return apierr.New("STEP_UP_REQUIRED", "Verify MFA for this application suspension.")
	}
	return s.Run(ctx, raw, "ops.applications.suspend", "ops:applications:manage", digest, func(q *db.Queries, current Session) error {
		app, err := q.LockApplicationForUpdate(ctx, db.LockApplicationForUpdateParams{ApplicationID: applicationID})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("NOT_FOUND", "application was not found")
		}
		if err != nil {
			return err
		}
		// Consent and installation creation hold the application lock; child
		// creation holds every owner. Read descendants only after acquiring all
		// root chains so a concurrent creation cannot escape this transaction.
		targets, err := q.ListApplicationSuspensionMembers(ctx, db.ListApplicationSuspensionMembersParams{ApplicationID: app.ID, ClientID: nullable(app.ClientID)})
		if err != nil {
			return err
		}
		memberIDs := make([]string, len(targets))
		for i, target := range targets {
			memberIDs[i] = target.ID
		}
		if err := member.LockChainsTx(ctx, q, memberIDs...); err != nil {
			return err
		}
		if err := q.SuspendApplicationGlobally(ctx, db.SuspendApplicationGloballyParams{ApplicationID: app.ID}); err != nil {
			return err
		}
		spaces := map[string]struct{}{}
		for _, target := range targets {
			action := "ops.application.agent.stop"
			if target.Type == "application" {
				if err := q.SuspendApplicationMember(ctx, db.SuspendApplicationMemberParams{MemberID: target.ID}); err != nil {
					return err
				}
				if err := member.SuspendOwnedAgentsTx(ctx, q, target.ID); err != nil {
					return err
				}
				action = "ops.application.installation.suspend"
			} else if err := member.SetAgentSubtreeStatusTx(ctx, q, target.ID, "suspended"); err != nil {
				return err
			}
			spaces[target.SpaceID] = struct{}{}
			if err := audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{
				ActorType: "operator_session", ActorID: current.UserID, UserID: current.UserID,
				Action: action, Outcome: "success", MemberID: target.ID, ApplicationID: app.ID,
				Metadata: map[string]string{"client_id": app.ClientID},
			}); err != nil {
				return err
			}
		}
		spaceIDs := make([]string, 0, len(spaces))
		for id := range spaces {
			spaceIDs = append(spaceIDs, id)
		}
		slices.Sort(spaceIDs)
		for _, id := range spaceIDs {
			if _, err := q.BumpPolicyVersion(ctx, db.BumpPolicyVersionParams{ID: id}); err != nil {
				return err
			}
		}
		return audit.Write(ctx, q, "operator_session", current.UserID, "ops.application.suspend", app.ID, "success")
	})
}

func publicApplicationReview(id, spaceID, name, clientID string, redirectsJSON, manifestJSON, pendingJSON []byte, reviewStatus, status string, createdAt time.Time, humanOIDCEnabled bool) (PublicApplicationReview, error) {
	out := PublicApplicationReview{ID: id, SpaceID: spaceID, Name: name, ClientID: clientID,
		ReviewStatus: reviewStatus, Status: status, CreatedAt: createdAt, HumanOIDCEnabled: humanOIDCEnabled}
	if err := json.Unmarshal(redirectsJSON, &out.RedirectURIs); err != nil {
		return PublicApplicationReview{}, err
	}
	if err := json.Unmarshal(manifestJSON, &out.ManifestPermissions); err != nil {
		return PublicApplicationReview{}, err
	}
	if len(pendingJSON) > 0 {
		if err := json.Unmarshal(pendingJSON, &out.PendingManifestPermissions); err != nil {
			return PublicApplicationReview{}, err
		}
	}
	if err := out.setReviewETag(); err != nil {
		return PublicApplicationReview{}, err
	}
	return out, nil
}

func (item *PublicApplicationReview) setReviewETag() error {
	view := *item
	view.CreatedAt = view.CreatedAt.UTC()
	view.ReviewETag = ""
	encoded, err := json.Marshal(view)
	if err != nil {
		return err
	}
	item.ReviewETag = fmt.Sprintf(`"%x"`, sha256.Sum256(encoded))
	return nil
}
