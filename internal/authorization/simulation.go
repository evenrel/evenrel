package authorization

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/authz/delta"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type SimulationChange struct {
	Operation   string   `json:"operation" enum:"grant_role,grant_permission,revoke_grant,replace_agent_grants,set_space_envelope"`
	RoleID      string   `json:"role_id,omitempty" maxLength:"128"`
	GrantID     string   `json:"grant_id,omitempty" maxLength:"128"`
	Scope       string   `json:"scope,omitempty" enum:"self,space"`
	Permissions []string `json:"permissions,omitempty" minItems:"1" maxItems:"64" nullable:"false"`
	Included    *bool    `json:"included,omitempty"`
}

type Simulation struct {
	Before, After   engine.Decision
	PolicyVersion   int64
	GrantScopeAdded bool
}

type policyPreview struct {
	spaceID, permission string
	included            *bool
	rows                []db.ListMemberAssignmentsRow
}

func (in CheckRequest) assignments(ctx context.Context, q *db.Queries, memberID, spaceID string) ([]engine.Assignment, error) {
	if in.preview == nil {
		assignments, _, err := assignmentsQueriesWithMemberSpace(ctx, q, memberID, spaceID, in.Permission)
		return assignments, err
	}
	rows := in.preview.rows
	if memberID != in.MemberID {
		// An Agent's proposed direct grants never transfer to its owners. A
		// Space envelope change applies to both sides of the intersection.
		var err error
		rows, err = q.ListMemberAssignments(ctx, db.ListMemberAssignmentsParams{
			MemberID: pgtype.Text{String: memberID, Valid: true}, PermissionKey: pgtype.Text{String: in.Permission, Valid: true},
		})
		if err != nil {
			return nil, err
		}
	}
	facts := newEnvelopeFacts(q)
	facts.preview = in.preview
	assignments, _, err := facts.assignmentsFromRows(ctx, rows, memberID, spaceID)
	return assignments, err
}

func (p *policyPreview) permitsSpace(ctx context.Context, q *db.Queries, spaceID string) (bool, error) {
	ancestors, err := spaceAncestorsQueries(ctx, q, spaceID)
	if errors.Is(err, errSpaceInactive) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, current := range append([]string{spaceID}, ancestors...) {
		if current == p.spaceID {
			if !*p.included {
				return false, nil
			}
			continue
		}
		entry, err := q.GetSpaceEnvelopePermission(ctx, db.GetSpaceEnvelopePermissionParams{SpaceID: current, PermissionKey: p.permission})
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil || !entry.Valid {
			return false, err
		}
	}
	return true, nil
}

// SimulateTx evaluates only the requested permission of one member. It shares
// the read-only transaction with credential and installation verification.
func (s *Service) SimulateTx(ctx context.Context, q *db.Queries, in CheckRequest, resourceType, resourceID string, changes []SimulationChange) (Simulation, error) {
	member, err := s.GetMemberTx(ctx, q, in.MemberID, in.ResourceSpace)
	if err != nil {
		return Simulation{}, err
	}
	if member.Kind != "human" && member.Kind != "agent" || len(changes) == 0 || len(changes) > 32 {
		return Simulation{}, invalidSimulation()
	}
	rows, err := q.ListMemberAssignments(ctx, db.ListMemberAssignmentsParams{
		MemberID: pgtype.Text{String: member.ID, Valid: true}, PermissionKey: pgtype.Text{String: in.Permission, Valid: true},
	})
	if err != nil {
		return Simulation{}, err
	}
	current := policyPreview{spaceID: member.SpaceID, permission: in.Permission, rows: rows}
	proposed := current
	proposed.rows = slices.Clone(rows)
	for i, change := range changes {
		if err := proposed.apply(ctx, q, member, i, change); err != nil {
			return Simulation{}, err
		}
	}
	in.preview = &current
	before, _, err := s.ExplainBusiness(ctx, in, resourceType, resourceID)
	if err != nil {
		return Simulation{}, err
	}
	in.preview = &proposed
	after, _, err := s.ExplainBusiness(ctx, in, resourceType, resourceID)
	if err != nil {
		return Simulation{}, err
	}
	space, err := q.GetSpace(ctx, db.GetSpaceParams{ID: member.SpaceID})
	if err != nil {
		return Simulation{}, err
	}
	result := Simulation{Before: before, After: after, PolicyVersion: space.PolicyVersion}
	// An excluded token or owner cannot inspect dormant grants by trying
	// additions and observing whether the existing scopes covered them.
	if after.Effect != engine.Allow {
		return result, nil
	}
	position, err := memberPositionTx(ctx, q, member.ID, member.SpaceID)
	if err != nil {
		return Simulation{}, err
	}
	snapshot := func(p *policyPreview) (delta.Snapshot, error) {
		in.preview = p
		assignments, err := in.assignments(ctx, q, member.ID, member.SpaceID)
		if err != nil {
			return delta.Snapshot{}, err
		}
		return permissionSnapshot(assignments, member.ID, position, member.Kind), nil
	}
	oldGrants, err := snapshot(&current)
	if err != nil {
		return Simulation{}, err
	}
	newGrants, err := snapshot(&proposed)
	if err != nil {
		return Simulation{}, err
	}
	graph, err := grantDeltaGraphTx(ctx, q, oldGrants, newGrants)
	if err != nil {
		return Simulation{}, err
	}
	change, err := delta.Evaluate(oldGrants, newGrants, graph)
	if err != nil {
		return Simulation{}, err
	}
	result.GrantScopeAdded = len(change.Permissions) != 0
	return result, nil
}

func invalidSimulation() error {
	return apierr.New("VALIDATION_FAILED", "the proposed change is invalid or unavailable for this subject")
}

func (p *policyPreview) apply(ctx context.Context, q *db.Queries, member Member, index int, change SimulationChange) error {
	if change.Operation == "set_space_envelope" {
		if change.Included == nil || change.Scope != "" || change.RoleID != "" || change.GrantID != "" || change.Permissions != nil {
			return invalidSimulation()
		}
		p.included = change.Included
		return nil
	}
	if change.Included != nil {
		return invalidSimulation()
	}
	if change.Operation == "revoke_grant" {
		if change.GrantID == "" || change.RoleID != "" || change.Scope != "" || change.Permissions != nil {
			return invalidSimulation()
		}
		grant, err := q.GetGrantInSpace(ctx, db.GetGrantInSpaceParams{ID: change.GrantID, SpaceID: p.spaceID})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (grant.RevokedAt.Valid || grant.GranteeMemberID.String != member.ID) {
			return invalidSimulation()
		}
		if err != nil {
			return err
		}
		p.rows = slices.DeleteFunc(p.rows, func(row db.ListMemberAssignmentsRow) bool { return row.GrantID == grant.ID })
		return nil
	}
	if change.Scope == "" {
		change.Scope = "space"
	}
	if change.GrantID != "" || (change.Scope != "self" && change.Scope != "space") {
		return invalidSimulation()
	}
	switch change.Operation {
	case "grant_role":
		if change.RoleID == "" || change.Permissions != nil {
			return invalidSimulation()
		}
		role, err := q.GetRoleInSpace(ctx, db.GetRoleInSpaceParams{ID: change.RoleID, SpaceID: p.spaceID})
		if errors.Is(err, pgx.ErrNoRows) {
			return invalidSimulation()
		}
		if err != nil {
			return err
		}
		if err := validateOrdinaryGrantRoleTx(ctx, q, role.ID); err != nil {
			var public *apierr.Error
			if errors.As(err, &public) {
				return invalidSimulation()
			}
			return err
		}
		permissions, err := q.ListRolePermissions(ctx, db.ListRolePermissionsParams{RoleID: role.ID})
		if err != nil {
			return err
		}
		matches := false
		for _, permission := range permissions {
			if permission.Status != "active" {
				return invalidSimulation()
			}
			matches = matches || permission.Key == p.permission
		}
		if !matches {
			return nil
		}
	case "grant_permission":
		if change.RoleID != "" || change.Permissions != nil {
			return invalidSimulation()
		}
	case "replace_agent_grants":
		if member.Kind != "agent" || change.RoleID != "" || len(change.Permissions) == 0 || len(change.Permissions) > 64 {
			return invalidSimulation()
		}
		agent, err := q.GetAgentMember(ctx, db.GetAgentMemberParams{MemberID: member.ID})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (agent.Source.String == "oauth" || agent.GroupStatus != "active") {
			return invalidSimulation()
		}
		if err != nil {
			return err
		}
		for _, key := range change.Permissions {
			if key == "" || strings.TrimSpace(key) != key {
				return invalidSimulation()
			}
		}
		if err := validateNewGrantPermissionsTx(ctx, q, change.Permissions); err != nil {
			var public *apierr.Error
			if errors.As(err, &public) {
				return invalidSimulation()
			}
			return err
		}
		p.rows = slices.DeleteFunc(p.rows, func(row db.ListMemberAssignmentsRow) bool {
			return !row.RoleID.Valid && row.GranteeMemberID.String == member.ID
		})
		if !slices.Contains(change.Permissions, p.permission) {
			return nil
		}
	default:
		return invalidSimulation()
	}
	permission, err := q.GetPermissionByKey(ctx, db.GetPermissionByKeyParams{Key: p.permission})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && permission.Status != "active" {
		return invalidSimulation()
	}
	if err != nil {
		return err
	}
	p.rows = append(p.rows, db.ListMemberAssignmentsRow{
		GrantID: "preview:" + strconv.Itoa(index), SpaceID: p.spaceID, RoleID: pgtype.Text{String: change.RoleID, Valid: change.RoleID != ""},
		Scope: change.Scope, AnchorSpaceID: pgtype.Text{String: p.spaceID, Valid: true}, GranteeMemberID: pgtype.Text{String: member.ID, Valid: true},
		PermissionKey: permission.Key, PrincipalKinds: permission.PrincipalKinds, AgentApproval: permission.AgentApproval,
	})
	return nil
}
