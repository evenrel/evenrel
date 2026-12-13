package authorization

import (
	"bytes"
	"context"
	"errors"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/authz/delta"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/stepup"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const DirectoryGroupGrantOperation = "directory_groups.grants.create"

func DirectoryGroupGrantRequest(spaceID, directoryID, directoryGroupID string, in GrantInput) map[string]string {
	scope := in.Scope
	if scope == "" {
		scope = "space"
	}
	return map[string]string{
		"operation": DirectoryGroupGrantOperation, "space_id": spaceID, "directory_id": directoryID,
		"directory_group_id": directoryGroupID, "role_id": in.RoleID, "scope": scope,
		"anchor_space_id": in.AnchorSpaceID, "anchor_group_id": in.AnchorGroupID,
	}
}

func (s *Service) CreateDirectoryGroupGrant(ctx context.Context, actorID, spaceID, directoryID, directoryGroupID string, in GrantInput) (Grant, error) {
	if directoryID == "" || directoryGroupID == "" || in.RoleID == "" || len(in.Permissions) != 0 {
		return Grant{}, apierr.New("VALIDATION_FAILED", "a directory group grant requires a directory, group and role")
	}
	return s.createGroupGrant(ctx, actorID, spaceID, "", DirectoryGroupGrantRequest(spaceID, directoryID, directoryGroupID, in), in)
}

func directoryGrantGroupTx(ctx context.Context, q *db.Queries, request map[string]string) (string, error) {
	directory, err := q.GetDirectory(ctx, db.GetDirectoryParams{ID: request["directory_id"]})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (directory.Status != "active" || directory.SpaceID != request["space_id"]) {
		return "", apierr.New("NOT_FOUND", "the active directory group was not found")
	}
	if err != nil {
		return "", err
	}
	group, err := q.GetDirectoryGroupByID(ctx, db.GetDirectoryGroupByIDParams{DirectoryID: directory.ID, ID: request["directory_group_id"]})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", apierr.New("NOT_FOUND", "the active directory group was not found")
	}
	return group.GroupID, err
}

func (s *Service) authorizeDirectoryGroupGrantTx(ctx context.Context, q *db.Queries, actorID string, request map[string]string) error {
	digest, err := stepup.DigestValue(request)
	if err != nil {
		return err
	}
	spaceID := request["space_id"]
	ctx = BindGovernanceApproval(ctx, DirectoryGroupGrantOperation, spaceID, digest)
	decision, err := s.checkGovernanceTx(ctx, q, CheckRequest{MemberID: actorID, Permission: "auth.connections:manage", ResourceSpace: spaceID})
	if err != nil {
		return err
	}
	if decision.Effect != engine.Allow {
		return apierr.New(decision.Code, "The authorization engine denied directory grant configuration.")
	}
	actor, err := q.GetMemberForAuthorization(ctx, db.GetMemberForAuthorizationParams{ID: actorID})
	if err != nil || actor.Type == "agent" {
		return err
	}
	proof, ok := stepup.RequirementFromContext(ctx)
	if !ok || proof.Operation != DirectoryGroupGrantOperation || !bytes.Equal(proof.Digest, digest) {
		return apierr.New("STEP_UP_REQUIRED", "complete step-up for this directory group grant")
	}
	issued, err := q.GetSession(ctx, db.GetSessionParams{ID: proof.SessionID})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if issued.UserID == "" || issued.UserID != HumanActorUserID(ctx, actorID) || issued.MemberID.Valid && issued.MemberID.String != actorID {
		return apierr.New("STEP_UP_REQUIRED", "complete step-up for this directory group grant")
	}
	return nil
}

func directoryGroupSnapshotTx(ctx context.Context, q *db.Queries, spaceID, groupID string) (delta.Snapshot, error) {
	// Model a future directory member using only the group's inherited grants.
	// Existing members may already have independent grants that mask this delta.
	rows, err := q.ListMemberAssignments(ctx, db.ListMemberAssignmentsParams{CohortGroupID: pgtype.Text{String: groupID, Valid: true}})
	if err != nil {
		return delta.Snapshot{}, err
	}
	assignments, _, err := assignmentsFromRows(ctx, q, rows, groupID, spaceID)
	if err != nil {
		return delta.Snapshot{}, err
	}
	return permissionSnapshot(assignments, groupID, delta.Node{Kind: delta.Group, ID: groupID}, "human"), nil
}

func (s *Service) coverDirectoryGroupDeltaTx(ctx context.Context, q *db.Queries, actorID, spaceID, groupID string, before delta.Snapshot) error {
	change, err := directoryGroupDeltaTx(ctx, q, spaceID, groupID, before)
	if err != nil {
		return err
	}
	return s.coverPositiveGrantDeltaTx(ctx, q, change, actorID, groupID, "human", spaceID)
}

func directoryGroupDeltaTx(ctx context.Context, q *db.Queries, spaceID, groupID string, before delta.Snapshot) (delta.Result, error) {
	after, err := directoryGroupSnapshotTx(ctx, q, spaceID, groupID)
	if err != nil {
		return delta.Result{}, err
	}
	graph, err := grantDeltaGraphTx(ctx, q, before, after)
	if err != nil {
		return delta.Result{}, err
	}
	return delta.Evaluate(before, after, graph)
}

// The editor needs to cover a directory group's future members even if its
// current members have no delta. Preview the change before checking authority
// so a new role permission cannot contribute to the editor's own coverage.
func (s *Service) updateRolePermissionsTx(ctx context.Context, q *db.Queries, editorID, spaceID, roleID string, permissions []string) error {
	groups, err := q.ListActiveDirectoryRoleGrantGroups(ctx, db.ListActiveDirectoryRoleGrantGroupsParams{RoleID: roleID, SpaceID: spaceID})
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return replaceRolePermissionsTx(ctx, q, roleID, permissions)
	}
	before := make([]delta.Snapshot, len(groups))
	for i, groupID := range groups {
		before[i], err = directoryGroupSnapshotTx(ctx, q, spaceID, groupID)
		if err != nil {
			return err
		}
	}
	if err := q.BeginDirectoryAuthorityPreview(ctx); err != nil {
		return err
	}
	if err := replaceRolePermissionsTx(ctx, q, roleID, permissions); err != nil {
		return err
	}
	changes := make([]delta.Result, len(groups))
	for i, groupID := range groups {
		changes[i], err = directoryGroupDeltaTx(ctx, q, spaceID, groupID, before[i])
		if err != nil {
			return err
		}
	}
	if err := q.RestoreDirectoryAuthorityPreview(ctx); err != nil {
		return err
	}
	if err := q.EndDirectoryAuthorityPreview(ctx); err != nil {
		return err
	}
	for i, groupID := range groups {
		if err := s.coverPositiveGrantDeltaTx(ctx, q, changes[i], editorID, groupID, "human", spaceID); err != nil {
			return err
		}
	}
	return replaceRolePermissionsTx(ctx, q, roleID, permissions)
}

func replaceRolePermissionsTx(ctx context.Context, q *db.Queries, roleID string, permissions []string) error {
	if err := q.ClearRolePermissions(ctx, db.ClearRolePermissionsParams{RoleID: roleID}); err != nil {
		return err
	}
	return addRolePermissions(ctx, q, roleID, permissions)
}
