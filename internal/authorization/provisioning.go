package authorization

import (
	"context"
	"slices"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/authz/delta"
	"github.com/evenrel/evenrel/internal/db"
)

// HumanActorUserID identifies the verified account that configured automation.
// Persisting both identities prevents a revoked shared binding from continuing
// to exercise another user's authority through that automation.
func HumanActorUserID(ctx context.Context, memberID string) string {
	actor, _ := ctx.Value(humanActorKey{}).(humanActor)
	if actor.memberID == memberID {
		return actor.userID
	}
	return ""
}

// LockProvisioningTx stabilizes provisioning targets before the directory lock.
// Match account -> member/owner -> Space/group order used by governance writes.
// This only acquires locks; the directory credential and positive delta must be
// checked separately in the same transaction.
func LockProvisioningTx(ctx context.Context, q *db.Queries, spaceID string, userIDs, memberIDs []string) error {
	if err := lockProvisioningUsersTx(ctx, q, userIDs); err != nil {
		return err
	}
	if err := lockAuthorizationMembersTx(ctx, q, memberIDs...); err != nil {
		return err
	}
	return lockAuthorizationNodesTx(ctx, q, spaceID, "")
}

func lockProvisioningUsersTx(ctx context.Context, q *db.Queries, userIDs []string) error {
	users := slices.Clone(userIDs)
	slices.Sort(users)
	for _, id := range slices.Compact(users) {
		if id != "" {
			if _, err := q.LockUserForAuthorization(ctx, db.LockUserForAuthorizationParams{ID: id}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ApplyDirectoryAuthorityTx uses the ordinary before/after evaluator for
// group synchronization. Callers already hold every
// affected account/member and governing node lock. Preview the deterministic
// database-only mutation under a savepoint, then restore it before checking the
// configurator: automation cannot use newly acquired authority to cover itself.
// Apply once more only after coverage succeeds. No configurator is invented
// for old directories: any positive delta then fails closed.
func (s *Service) ApplyDirectoryAuthorityTx(ctx context.Context, q *db.Queries, actorID, spaceID, groupID string, memberIDs []string, mutate func() error) error {
	before := make(map[string]delta.Snapshot, len(memberIDs))
	kinds := make(map[string]string, len(memberIDs))
	for _, id := range memberIDs {
		m, err := q.GetMemberForAuthorization(ctx, db.GetMemberForAuthorizationParams{ID: id})
		if err != nil {
			return err
		}
		kinds[id] = m.Type
		snapshot, err := s.provisioningAuthoritySnapshotTx(ctx, q, id, spaceID, kinds[id])
		if err != nil {
			return err
		}
		before[id] = snapshot
	}
	if err := q.BeginDirectoryAuthorityPreview(ctx); err != nil {
		return err
	}
	if err := mutate(); err != nil {
		return err
	}
	after := make(map[string]delta.Snapshot, len(memberIDs))
	for _, id := range memberIDs {
		snapshot, err := s.provisioningAuthoritySnapshotTx(ctx, q, id, spaceID, kinds[id])
		if err != nil {
			return err
		}
		after[id] = snapshot
	}
	if err := q.RestoreDirectoryAuthorityPreview(ctx); err != nil {
		return err
	}
	for _, id := range memberIDs {
		// A group deletion can remove a scope anchor in the preview. Resolve
		// ancestry only after restoring the original state.
		graph, err := grantDeltaGraphTx(ctx, q, before[id], after[id])
		if err != nil {
			return err
		}
		change, err := delta.Evaluate(before[id], after[id], graph)
		if err != nil {
			return err
		}
		if len(change.Permissions) == 0 && len(change.Rights) == 0 {
			continue
		}
		if actorID == "" {
			return apierr.New("AUTHORITY_DELTA_NOT_COVERED", "rotate the directory token to establish a current configurator before granting authority")
		}
		if err := s.authorizeGroupTx(ctx, q, actorID, "auth.connections:manage", spaceID, ""); err != nil {
			return err
		}
		if groupID == "" {
			if err := s.authorizeGroupTx(ctx, q, actorID, "auth.bindings:manage", spaceID, ""); err != nil {
				return err
			}
		}
		if len(change.Permissions) != 0 {
			if err := s.authorizeGroupTx(ctx, q, actorID, "auth.grants:assign", spaceID, groupID); err != nil {
				return err
			}
		}
		if len(change.Rights) != 0 {
			if err := s.authorizeGroupTx(ctx, q, actorID, "auth.assign_rights:manage", spaceID, groupID); err != nil {
				return err
			}
		}
		if err := s.coverPositiveGrantDeltaTx(ctx, q, change, actorID, id, kinds[id], spaceID); err != nil {
			return err
		}
	}
	if err := mutate(); err != nil {
		return err
	}
	return q.EndDirectoryAuthorityPreview(ctx)
}

// RestoreDirectoryBindingTx checks the authority gained by the returning user,
// even when another user remains bound to the same shared member. The caller
// holds the account, member, Space and directory locks.
func (s *Service) RestoreDirectoryBindingTx(ctx context.Context, q *db.Queries, actorID, spaceID, memberID, userID string) error {
	existing, err := q.HasActiveUserMemberBinding(ctx, db.HasActiveUserMemberBindingParams{UserID: userID, MemberID: memberID})
	if err != nil {
		return err
	}
	if existing {
		member, err := lockBindingTargetTx(ctx, q, spaceID, memberID, userID, true)
		if err != nil {
			return err
		}
		if member.BindingPolicy == "single" {
			count, err := q.CountActiveMemberBindings(ctx, db.CountActiveMemberBindingsParams{MemberID: memberID})
			if err != nil {
				return err
			}
			if count > 1 {
				return apierr.New("CONFLICT", "a single-binding member can have only one active user binding")
			}
		}
		// The binding already grants this user its current authority. Rewriting
		// it would also erase a possible expiration.
		return nil
	}
	change, err := s.bindingAuthorityDeltaTx(ctx, q, memberID, userID, spaceID)
	if err != nil {
		return err
	}
	if len(change.Permissions) != 0 || len(change.Rights) != 0 {
		if actorID == "" {
			return apierr.New("AUTHORITY_DELTA_NOT_COVERED", "rotate the directory token to establish a current configurator before granting authority")
		}
		if err := s.authorizeGroupTx(ctx, q, actorID, "auth.connections:manage", spaceID, ""); err != nil {
			return err
		}
		if err := s.authorizeGroupTx(ctx, q, actorID, "auth.bindings:manage", spaceID, ""); err != nil {
			return err
		}
	}
	if err := s.checkBindingTargetTx(ctx, q, actorID, spaceID, memberID, userID, true); err != nil {
		return err
	}
	return q.BindUserMember(ctx, db.BindUserMemberParams{UserID: userID, MemberID: memberID})
}

func (s *Service) provisioningAuthoritySnapshotTx(ctx context.Context, q *db.Queries, memberID, spaceID, kind string) (delta.Snapshot, error) {
	snapshot, err := s.grantAuthoritySnapshotTx(ctx, q, memberID, spaceID, kind)
	if err != nil {
		return delta.Snapshot{}, err
	}
	if kind == "human" {
		count, err := q.CountActiveMemberBindings(ctx, db.CountActiveMemberBindingsParams{MemberID: memberID})
		if err != nil {
			return delta.Snapshot{}, err
		}
		if count == 0 {
			return snapshot, nil
		}
	}
	snapshot.Rights, err = s.assignmentRightsSnapshotTx(ctx, q, memberID)
	return snapshot, err
}
