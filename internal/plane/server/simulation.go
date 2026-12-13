package server

import (
	"context"
	"strconv"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/store"
)

type SimulateInput struct {
	Authorization string `header:"Authorization"`
	Body          struct {
		CheckBody
		Changes []authorization.SimulationChange `json:"changes" minItems:"1" maxItems:"32" nullable:"false"`
	}
}

type SimulatedDecision struct {
	Decision string        `json:"decision"`
	DenyCode string        `json:"deny_code,omitempty"`
	Summary  string        `json:"summary"`
	Trace    []ExplainStep `json:"trace"`
}

type SimulationResult struct {
	Before          SimulatedDecision `json:"before"`
	After           SimulatedDecision `json:"after"`
	Changed         bool              `json:"changed"`
	GrantScopeAdded bool              `json:"grant_scope_added"`
	PolicyVersion   string            `json:"policy_version"`
}

type SimulateOutput struct {
	Body struct {
		Data SimulationResult `json:"data"`
	}
}

func (a *API) simulate(ctx context.Context, in *SimulateInput) (*SimulateOutput, error) {
	body := in.Body
	if len(body.Grants) > 0 || len(body.Roles) > 0 || len(body.Subject.unknown) > 0 {
		return nil, apierr.New("INLINE_GRANTS_NOT_ALLOWED", "use changes to describe the proposed policy")
	}
	if strings.TrimSpace(body.Action) == "" || body.Action != strings.TrimSpace(body.Action) ||
		strings.TrimSpace(body.Resource.SpaceID) == "" || strings.TrimSpace(body.Resource.Type) == "" || strings.TrimSpace(body.Resource.ID) == "" ||
		body.Subject.Token != "" && (body.Subject.MemberID != "" || body.Subject.UserID != "") || body.Subject.Token == "" && body.Subject.MemberID == "" {
		return nil, apierr.New("VALIDATION_FAILED", "supply a token or member assertion, action and resource with a Space")
	}
	parts := strings.Fields(in.Authorization)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil, apierr.New("CREDENTIAL_PLANE_MISMATCH", "an application API key is required")
	}
	if a.Applications == nil || a.Applications.Store == nil || a.Authorization == nil || a.Authorization.Store == nil {
		return nil, apierr.New("UNAVAILABLE", "application authorization is unavailable")
	}
	ctx = store.WithReadOnlySnapshot(ctx)
	var result authorization.Simulation
	err := a.Applications.Store.InTx(ctx, func(q *db.Queries) error {
		key, err := a.Applications.VerifyKeyTx(ctx, q, parts[1])
		if err != nil {
			return err
		}
		if err := a.authorizeSimulation(ctx, q, key, in); err != nil {
			return err
		}
		var subject resolvedSubject
		if strings.HasPrefix(body.Subject.Token, "ply_ag_") {
			if a.Agents == nil {
				return apierr.New("UNAVAILABLE", "Agent credentials are unavailable")
			}
			credential, err := a.Agents.VerifyKeyTx(ctx, q, body.Subject.Token)
			if err != nil {
				return err
			}
			subject = resolvedSubject{ID: credential.MemberID, SpaceID: credential.SpaceID, Type: "agent"}
		} else {
			subject, err = a.resolveSubjectWithQueries(ctx, q, key, body.Subject, body.Resource.SpaceID)
			if err != nil {
				return err
			}
		}
		if subject.SpaceID != body.Resource.SpaceID {
			return apierr.New("SUBJECT_NOT_FOUND", "the subject is unavailable in this Space")
		}
		check := authorization.CheckRequest{
			MemberID: subject.ID, Permission: body.Action, ResourceSpace: body.Resource.SpaceID, TokenScopes: subject.Scopes,
			ResourceOwner: body.Resource.OwnerMemberID, ResourceGroup: body.Resource.GroupID,
		}
		result, err = a.Authorization.SimulateTx(ctx, q, check, body.Resource.Type, body.Resource.ID, body.Changes)
		if err != nil {
			return err
		}
		if subject.UserID != "" {
			bound, err := a.Authorization.UserBoundToMemberTx(ctx, q, subject.UserID, subject.ID)
			if err != nil {
				return err
			}
			if !bound {
				return apierr.New("SUBJECT_NOT_FOUND", "the subject binding is no longer active")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	describe := func(decision engine.Decision) SimulatedDecision {
		decision.Trace = append([]engine.TraceStep{engine.Passed("application", "the application installation and API key cover this preview")}, decision.Trace...)
		out := SimulatedDecision{Decision: string(decision.Effect), Summary: explainSummary(body.Action, decision), Trace: explainTrace(decision)}
		if decision.Effect == engine.Deny {
			out.DenyCode = decision.Code
		}
		return out
	}
	out := &SimulateOutput{}
	out.Body.Data.Before = describe(result.Before)
	out.Body.Data.After = describe(result.After)
	out.Body.Data.Changed = result.Before.Effect != result.After.Effect || result.Before.Code != result.After.Code
	out.Body.Data.GrantScopeAdded = result.GrantScopeAdded
	out.Body.Data.PolicyVersion = strconv.FormatInt(result.PolicyVersion, 10)
	return out, nil
}

func (a *API) authorizeSimulation(ctx context.Context, q *db.Queries, key application.Key, in *SimulateInput) error {
	denied := apierr.New("PERMISSION_DENIED", "the application cannot preview this policy")
	required := []string{"auth.authz:explain"}
	for _, change := range in.Body.Changes {
		if change.Operation == "grant_role" || change.Operation == "revoke_grant" {
			required = append(required, "auth.grants:assign")
			break
		}
	}
	for _, permission := range required {
		if !contains(key.Scopes, permission) {
			return denied
		}
	}
	resource := in.Body.Resource
	memberID, denyCode, err := a.Applications.ResolveKeyInstallationTx(ctx, q, key, resource.SpaceID)
	if err != nil {
		return err
	}
	if denyCode != "" {
		return denied
	}
	// Every supported change affects a Space-level policy or member. A
	// group-scoped installation cannot use a resource in its group to widen it.
	for _, permission := range required {
		check := authorization.CheckRequest{MemberID: memberID, Permission: permission, ResourceSpace: resource.SpaceID}
		decision, err := a.Authorization.CheckTx(ctx, q, check)
		if err != nil {
			return err
		}
		if decision.Effect != engine.Allow {
			return denied
		}
	}
	if resource.GroupID != "" || resource.OwnerMemberID != "" {
		decision, err := a.Authorization.CheckTx(ctx, q, authorization.CheckRequest{
			MemberID: memberID, Permission: required[0], ResourceSpace: resource.SpaceID,
			ResourceGroup: resource.GroupID, ResourceOwner: resource.OwnerMemberID,
		})
		if err != nil {
			return err
		}
		if decision.Effect != engine.Allow {
			return denied
		}
	}
	return nil
}
