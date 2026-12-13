package authorization

import (
	"context"
	"errors"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// AgentListAccessTx locks the verified owner before reading the private group.
// The list itself requires self:read. Nested metadata must not grant a shortcut
// around the Space's role, grant or audit visibility rules.
func (s *Service) AgentListAccessTx(ctx context.Context, q *db.Queries, ownerID string) (db.ListAgentsForGroupParams, error) {
	var access db.ListAgentsForGroupParams
	if err := lockAuthorizationActorTx(ctx, q, ownerID); err != nil {
		return access, err
	}
	owner, err := s.GetMemberAnySpaceTx(ctx, q, ownerID)
	if err != nil {
		return access, err
	}
	if err := lockAuthorizationNodesTx(ctx, q, owner.SpaceID, ""); err != nil {
		return access, err
	}
	access.OwnerMemberID = pgtype.Text{String: owner.ID, Valid: true}
	group, err := q.GetAgentsGroupByOwner(ctx, db.GetAgentsGroupByOwnerParams{OwnerMemberID: access.OwnerMemberID})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return access, err
	}
	if group.ID != "" {
		if group.SpaceID != owner.SpaceID {
			return access, apierr.New("PERMISSION_DENIED", "the Agent group is outside the current Space")
		}
		access.GroupID = group.ID
		if err := lockAuthorizationNodesTx(ctx, q, owner.SpaceID, group.ID); err != nil {
			return access, err
		}
	}
	if err := validateHumanActorTx(ctx, q, owner.ID); err != nil {
		return access, err
	}
	decision, err := s.CheckTx(ctx, q, CheckRequest{
		MemberID: owner.ID, Permission: "self:read", ResourceSpace: owner.SpaceID, ResourceOwner: owner.ID,
	})
	if err != nil {
		return access, err
	}
	if decision.Effect != engine.Allow {
		return access, &apierr.Error{Code: decision.Code, Message: "The authorization engine denied this operation."}
	}
	actor, ok := ctx.Value(humanActorKey{}).(humanActor)
	if !ok || actor.userID == "" || actor.memberID != owner.ID || owner.Kind != "human" ||
		group.ID == "" || tokenScopesFor(ctx, owner.ID, nil) != nil {
		return access, nil
	}
	access.IncludeSummary = true
	allowed := func(permission, groupID string) (bool, error) {
		result, err := s.CheckTx(ctx, q, CheckRequest{
			MemberID: owner.ID, Permission: permission, ResourceSpace: owner.SpaceID, ResourceGroup: groupID,
		})
		return result.Effect == engine.Allow, err
	}
	access.IncludeExpiry, err = allowed("auth.audit:read", group.ID)
	if err != nil {
		return access, err
	}
	for _, check := range []struct{ permission, groupID string }{
		{"auth.grants:assign", ""}, {"auth.grants:assign", group.ID}, {"auth.roles:manage", ""},
	} {
		if visible, err := allowed(check.permission, check.groupID); err != nil || !visible {
			return access, err
		}
	}
	access.IncludeGrants = true
	return access, nil
}

// AuthorizeAgentMutationTx resolves the current target after the lifecycle
// service has locked the actor, target, and their owner chains. It uses the
// same current facts as Check; an HTTP preflight is never an authorization.
func (s *Service) AuthorizeAgentMutationTx(ctx context.Context, q *db.Queries, actorID, targetID, permission string) error {
	if s == nil {
		return apierr.New("UNAVAILABLE", "Agent management authorization is unavailable")
	}
	return s.authorizeMemberMutationTx(ctx, q, actorID, targetID, permission)
}

func (s *Service) authorizeMemberMutationTx(ctx context.Context, q *db.Queries, actorID, targetID, permission string) error {
	if err := lockAuthorizationMembersTx(ctx, q, actorID, targetID); err != nil {
		return err
	}
	if err := validateHumanActorTx(ctx, q, actorID); err != nil {
		return err
	}
	target, err := q.GetMemberForAuthorization(ctx, db.GetMemberForAuthorizationParams{ID: targetID})
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.New("NOT_FOUND", "management target was not found")
	}
	if err != nil {
		return err
	}
	if err := lockAuthorizationNodesTx(ctx, q, target.SpaceID, ""); err != nil {
		return err
	}
	groupID, err := resourceGroupForMemberTx(ctx, q, target.ID, target.SpaceID)
	if err != nil {
		return err
	}
	if err := lockAuthorizationNodesTx(ctx, q, target.SpaceID, groupID); err != nil {
		return err
	}
	decision, err := s.CheckTx(ctx, q, CheckRequest{
		MemberID: actorID, Permission: permission, ResourceSpace: target.SpaceID, ResourceGroup: groupID, ResourceOwner: target.ID,
	})
	if err != nil {
		return err
	}
	if decision.Effect != engine.Allow {
		return &apierr.Error{Code: decision.Code, Message: "The authorization engine denied this member operation.", Details: map[string]string{"permission": permission}}
	}
	return nil
}
