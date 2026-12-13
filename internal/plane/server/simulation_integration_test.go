package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/credential"
	"github.com/evenrel/evenrel/internal/route"
)

func simulationClient(t *testing.T, api *API, key string) func(SimulateInput, int) SimulateOutput {
	t.Helper()
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("simulation", "1.0.0")))
	parsers := credential.Validator{Server: credential.ServerParser{Applications: api.Applications}}
	server := httptest.NewServer(route.MiddlewareWithIdempotency(route.Server, mux, api.Applications.Store, parsers.Validate))
	t.Cleanup(server.Close)
	return func(input SimulateInput, want int) SimulateOutput {
		t.Helper()
		body, err := json.Marshal(input.Body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/server/v1/authz/simulate", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		response, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		for _, hidden := range []string{"decision_id", "PRIVATE_", key, input.Body.Subject.Token, input.Body.Subject.MemberID, input.Body.Resource.SpaceID} {
			if hidden != "" && bytes.Contains(raw, []byte(hidden)) {
				t.Fatal("simulation leaked a credential, private fact or authoritative decision ID")
			}
		}
		if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
			var failure struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			_ = json.Unmarshal(raw, &failure)
			t.Fatalf("simulation status=%d code=%q want %d with no-store", response.StatusCode, failure.Error.Code, want)
		}
		var result SimulateOutput
		if want == http.StatusOK {
			if err := json.Unmarshal(raw, &result.Body); err != nil {
				t.Fatal(err)
			}
			for _, decision := range []SimulatedDecision{result.Body.Data.Before, result.Body.Data.After} {
				if len(decision.Trace) == 0 || decision.Summary == "" || !strings.Contains(decision.Summary, decision.DenyCode) {
					t.Fatal("simulation omitted explanation or mismatched its denial")
				}
			}
		}
		return result
	}
}

func TestSimulationMatchesAppliedGrantChangesWithoutPersistence(t *testing.T) {
	ctx := t.Context()
	st, authz, owner, spaceID, key, sessions := newServerFixtureWithPoolLimit(t, 1)
	apps := &application.Service{Store: st, Authorization: authz, HMACKeys: [][]byte{[]byte(strings.Repeat("s", 32))}}
	api := &API{Applications: apps, Authorization: authz, Sessions: sessions}
	preview := simulationClient(t, api, key)
	member, err := authz.CreateMember(ctx, owner.ID, "usr_server_actor", spaceID, "PRIVATE_PREVIEW", "human", "single")
	if err != nil {
		t.Fatal(err)
	}
	role, err := authz.CreateRole(ctx, owner.ID, spaceID, "PRIVATE_AUDITOR", "", []string{"auth.audit:read"})
	if err != nil {
		t.Fatal(err)
	}
	var input SimulateInput
	input.Body.CheckBody = CheckBody{Subject: CheckSubject{MemberID: member.ID, UserID: "usr_server_actor"}, Action: "auth.audit:read", Resource: CheckResource{Type: "invoice", ID: "inv_preview", SpaceID: spaceID}}
	input.Body.Changes = []authorization.SimulationChange{{Operation: "grant_permission"}}
	preview(input, http.StatusForbidden)
	if _, err := st.Pool.Exec(ctx, `UPDATE api_keys SET scopes = '["auth.authz:check","auth.authz:explain"]'`); err != nil {
		t.Fatal(err)
	}
	baseline := func() string {
		t.Helper()
		var state string
		err := st.Pool.QueryRow(ctx, `SELECT json_build_array(
			(SELECT count(*) FROM authorization_grants),
			(SELECT count(*) FROM audit_logs),
			(SELECT policy_version FROM spaces WHERE id = $1),
			(SELECT last_used_at FROM api_keys WHERE name='server-test'))::text`, spaceID).Scan(&state)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	start := baseline()
	result := preview(input, http.StatusOK).Body.Data
	if result.Before.DenyCode != "NO_MATCHING_PERMISSION" || result.After.Decision != "allow" || !result.Changed || !result.GrantScopeAdded || result.PolicyVersion == "" {
		t.Fatalf("unexpected grant preview %+v", result)
	}
	if baseline() != start {
		t.Fatal("preview changed stored policy, audit or credential state")
	}
	invalid := input
	invalid.Body.Grants = json.RawMessage(`[]`)
	preview(invalid, http.StatusBadRequest)
	invalid = input
	invalid.Body.Subject.UserID = "usr_unbound"
	preview(invalid, http.StatusNotFound)
	invalid = input
	invalid.Body.Resource.SpaceID = "spc_inaccessible"
	invalid.Body.Subject.MemberID = "mem_unknown"
	preview(invalid, http.StatusForbidden)
	invalid = input
	invalid.Body.Changes = []authorization.SimulationChange{{Operation: "grant_permission"}, {Operation: "set_space_envelope"}}
	preview(invalid, http.StatusBadRequest)
	if baseline() != start {
		t.Fatal("invalid preview committed a partial result")
	}
	input.Body.Changes = []authorization.SimulationChange{{Operation: "grant_role", RoleID: role.ID}}
	preview(input, http.StatusForbidden)
	if _, err := st.Pool.Exec(ctx, `UPDATE api_keys SET scopes = '["auth.authz:check","auth.authz:explain","auth.grants:assign"]'`); err != nil {
		t.Fatal(err)
	}
	preview(input, http.StatusForbidden)
	if _, err := st.Pool.Exec(ctx, `INSERT INTO authorization_grants (id,space_id,permission_keys,grantee_member_id,scope,anchor_space_id,granted_by)
		SELECT 'grt_simulation_assign',$1,'["auth.grants:assign"]',member_id,'space',$1,$2 FROM application_installations WHERE space_id=$1`, spaceID, owner.ID); err != nil {
		t.Fatal(err)
	}
	check := func(want SimulatedDecision) {
		t.Helper()
		out, err := api.check(ctx, &CheckInput{Authorization: "Bearer " + key, Body: input.Body.CheckBody})
		if err != nil {
			t.Fatal(err)
		}
		if out.Body.Data.Decision != want.Decision || out.Body.Data.DenyCode != want.DenyCode {
			t.Fatal("applied policy and simulated decision differ")
		}
	}
	start = baseline()
	result = preview(input, http.StatusOK).Body.Data
	if baseline() != start || result.After.Decision != "allow" {
		t.Fatal("role preview persisted or failed to grant")
	}
	check(result.Before)
	grant, err := authz.CreateGrant(ctx, owner.ID, spaceID, member.ID, role.ID, "space", spaceID)
	if err != nil {
		t.Fatal(err)
	}
	check(result.After)
	result = preview(input, http.StatusOK).Body.Data
	if result.Changed || result.GrantScopeAdded {
		t.Fatal("covered duplicate grant expanded authority")
	}
	input.Body.Changes = []authorization.SimulationChange{{Operation: "revoke_grant", GrantID: "grt_server_app_manage"}}
	preview(input, http.StatusBadRequest)
	input.Body.Changes = []authorization.SimulationChange{{Operation: "revoke_grant", GrantID: grant.ID}}
	result = preview(input, http.StatusOK).Body.Data
	if result.After.Decision != "deny" || !result.Changed || result.GrantScopeAdded {
		t.Fatal("revocation preview mismatch")
	}
	check(result.Before)
	if err := authz.RevokeGrant(ctx, owner.ID, spaceID, grant.ID); err != nil {
		t.Fatal(err)
	}
	check(result.After)
	if _, err := st.Pool.Exec(ctx, `UPDATE application_installations SET status = 'suspended'`); err != nil {
		t.Fatal(err)
	}
	preview(input, http.StatusForbidden)
}

func TestSimulationChecksAgentOwnerAndSpaceEnvelope(t *testing.T) {
	ctx := t.Context()
	st, authz, owner, spaceID, key, sessions := newServerFixture(t)
	agents := &agent.Service{Store: st}
	created, raw, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: owner.ID, Name: "PRIVATE_AGENT"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE api_keys SET scopes = '["auth.authz:check","auth.authz:explain"]', allow_subject_assertion=false`); err != nil {
		t.Fatal(err)
	}
	api := &API{Applications: &application.Service{Store: st, HMACKeys: [][]byte{[]byte(strings.Repeat("s", 32))}}, Authorization: authz, Agents: agents, Sessions: sessions}
	preview := simulationClient(t, api, key)
	var input SimulateInput
	input.Body.CheckBody = CheckBody{Subject: CheckSubject{MemberID: created.ID}, Action: "self:read", Resource: CheckResource{Type: "invoice", ID: "inv_preview", SpaceID: spaceID}}
	replace := authorization.SimulationChange{Operation: "replace_agent_grants", Permissions: []string{"self:read"}}
	input.Body.Changes = []authorization.SimulationChange{replace}
	preview(input, http.StatusBadRequest)
	narrow, err := sessions.CreateAgentDelegatedAccess(ctx, created.ID, spaceID, "server-test-client", owner.ID, []string{"self:read"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	limited := input
	limited.Body.Subject = CheckSubject{Token: narrow.AccessToken}
	limited.Body.Action = "auth.members:read"
	limited.Body.Changes = []authorization.SimulationChange{{Operation: "grant_permission"}}
	blocked := preview(limited, http.StatusOK).Body.Data
	if blocked.Before.DenyCode != "TOKEN_SCOPE_EXCLUDED" || blocked.After.DenyCode != "TOKEN_SCOPE_EXCLUDED" || blocked.GrantScopeAdded || blocked.Changed {
		t.Fatal("preview disclosed a permission outside the delegated token scope")
	}
	input.Body.Subject = CheckSubject{Token: raw}
	result := preview(input, http.StatusOK).Body.Data
	if result.After.Decision != "allow" {
		t.Fatalf("Agent projection failed: %s", result.After.DenyCode)
	}
	var untouched bool
	if err := st.Pool.QueryRow(ctx, `SELECT last_used_at IS NULL FROM agent_credentials WHERE member_id=$1`, created.ID).Scan(&untouched); err != nil || !untouched {
		t.Fatal("simulation touched Agent credential")
	}
	if _, err := authz.ReplaceAgentGrants(ctx, owner.ID, spaceID, created.ID, []string{"self:read"}, "space", spaceID); err != nil {
		t.Fatal(err)
	}
	check, err := api.check(ctx, &CheckInput{Authorization: "Bearer " + key, Body: input.Body.CheckBody})
	if err != nil || check.Body.Data.Decision != result.After.Decision {
		t.Fatal("Agent grant and simulation diverged")
	}
	input.Body.Changes = []authorization.SimulationChange{replace, {Operation: "set_space_envelope", Included: new(false)}}
	result = preview(input, http.StatusOK).Body.Data
	if result.Before.Decision != "allow" || result.After.DenyCode != "ENVELOPE_EXCLUDED" {
		t.Fatal("envelope projection failed")
	}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO space_envelopes (space_id) VALUES ($1)`, spaceID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO space_envelope_entries (space_id,permission_id,mode) SELECT $1,id,'delegate' FROM permissions WHERE key <> 'self:read'`, spaceID); err != nil {
		t.Fatal(err)
	}
	check, err = api.check(ctx, &CheckInput{Authorization: "Bearer " + key, Body: input.Body.CheckBody})
	if err != nil || check.Body.Data.DenyCode != result.After.DenyCode {
		t.Fatal("applied envelope and simulation diverged")
	}
	input.Body.Changes = []authorization.SimulationChange{{Operation: "set_space_envelope", Included: new(true)}}
	result = preview(input, http.StatusOK).Body.Data
	if result.Before.DenyCode != "ENVELOPE_EXCLUDED" || result.After.Decision != "allow" {
		t.Fatal("owner envelope was not projected")
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE authorization_grants SET revoked_at = now() WHERE grantee_member_id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if got := preview(input, http.StatusOK).Body.Data; got.After.DenyCode != "OWNER_ENVELOPE_EXCLUDED" || got.GrantScopeAdded {
		t.Fatal("preview bypassed owner or disclosed excluded authority")
	}
}
