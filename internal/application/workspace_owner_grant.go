package application

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/oklog/ulid/v2"
)

// GrantBootstrapOwnerPermissions applies an explicit deployment operator's grant
// to the original owner of an active bootstrap receipt. Replays cannot revive a
// revoked grant or change another member's authority.
func GrantBootstrapOwnerPermissions(ctx context.Context, st *store.Store, policy WorkspaceBootstrapPolicy, owner WorkspaceBootstrapResult, permissions []string) (string, error) {
	if !ids.ApplicationID(policy.ApplicationID).Valid() || !ids.UserID(owner.UserID).Valid() ||
		!ids.SpaceID(owner.SpaceID).Valid() || !ids.MemberID(owner.MemberID).Valid() {
		return "", errors.New("configured bootstrap application and exact workspace owner IDs are required")
	}
	if len(permissions) == 0 || len(permissions) > 16 {
		return "", errors.New("provide one to sixteen workspace owner permissions")
	}
	keys := slices.Clone(permissions)
	slices.Sort(keys)
	for _, key := range keys {
		if !slices.Contains(policy.OwnerPermissions, key) {
			return "", errors.New("requested permissions must be in the configured workspace owner policy")
		}
	}
	keys = slices.Compact(keys)
	encoded, err := json.Marshal(keys)
	if err != nil {
		return "", err
	}
	key := strings.Join([]string{policy.ApplicationID, owner.UserID, owner.SpaceID, owner.MemberID, string(encoded)}, "\x00")
	digest := sha256.Sum256([]byte(key))
	var grantULID ulid.ULID
	copy(grantULID[:], digest[:])
	grantID := "grt_" + grantULID.String()
	err = st.InTx(ctx, func(q *db.Queries) error {
		user, err := q.LockUserForStatus(ctx, db.LockUserForStatusParams{ID: owner.UserID})
		if err != nil {
			return err
		}
		if user.Status != "active" || !user.EmailVerifiedAt.Valid {
			return errors.New("the workspace owner must be active and email verified")
		}
		if _, err := q.LockSpaceForAuthorization(ctx, db.LockSpaceForAuthorizationParams{ID: owner.SpaceID}); err != nil {
			return err
		}
		if _, err := q.LockMemberForAuthorization(ctx, db.LockMemberForAuthorizationParams{ID: owner.MemberID}); err != nil {
			return err
		}
		if _, err := q.LockUserMemberBinding(ctx, db.LockUserMemberBindingParams{UserID: owner.UserID, MemberID: owner.MemberID}); err != nil {
			return err
		}
		receipt, err := q.GetWorkspaceBootstrap(ctx, db.GetWorkspaceBootstrapParams{
			ApplicationID: policy.ApplicationID, UserID: owner.UserID, WorkspaceKey: owner.WorkspaceKey,
		})
		if err != nil {
			return err
		}
		if !receipt.Active || receipt.SpaceID != owner.SpaceID || receipt.MemberID != owner.MemberID {
			return errors.New("the workspace owner does not match an active bootstrap receipt")
		}
		for _, key := range keys {
			permission, err := q.GetPermissionByKey(ctx, db.GetPermissionByKeyParams{Key: key})
			if err != nil {
				return err
			}
			var kinds []string
			if err := json.Unmarshal(permission.PrincipalKinds, &kinds); err != nil {
				return err
			}
			if permission.Status != "active" || !permission.Delegable || !slices.Contains(kinds, "human") {
				return errors.New("requested permissions must be active and delegable to humans")
			}
		}
		prior, err := q.GetGrantInSpace(ctx, db.GetGrantInSpaceParams{ID: grantID, SpaceID: owner.SpaceID})
		if err == nil {
			if prior.RevokedAt.Valid {
				return errors.New("the workspace owner grant was revoked")
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := q.CreateGrant(ctx, db.CreateGrantParams{
			ID: grantID, SpaceID: owner.SpaceID, PermissionKeys: encoded,
			GranteeMemberID: pgtype.Text{String: owner.MemberID, Valid: true}, Scope: "space",
			AnchorSpaceID: pgtype.Text{String: owner.SpaceID, Valid: true}, GrantedBy: "system",
		}); err != nil {
			return err
		}
		return audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{
			ActorType: "system", ActorID: "system", UserID: owner.UserID, MemberID: owner.MemberID,
			ApplicationID: policy.ApplicationID, Action: "workspace.bootstrap_owner.grant", Outcome: "success",
			Resource: audit.Resource{Type: "grant", ID: grantID, SpaceID: owner.SpaceID},
			Metadata: map[string]string{"permissions": strings.Join(keys, ",")},
		})
	})
	if err != nil {
		return "", err
	}
	return grantID, nil
}
