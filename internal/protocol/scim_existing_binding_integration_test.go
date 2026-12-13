package protocol

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/mail"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/space"
	"github.com/pquerna/otp/totp"
)

func TestSCIMReactivationPreservesPreviouslyRestoredBinding(t *testing.T) {
	for _, policy := range []string{"single", "shared", "removed"} {
		t.Run(policy, func(t *testing.T) {
			f := newSCIMRightsFixture(t)
			user := f.provision(t, "Users", map[string]any{
				"externalId": "returning", "userName": "returning@example.test", "displayName": "Returning worker", "active": true,
			})
			memberID := f.memberID(t, "Returning worker")
			memberPath := f.spacePath() + "/members/" + memberID
			bindings := func() []authorization.Binding {
				t.Helper()
				return employeeLifecycleData[[]authorization.Binding](t, f.client.send(t, http.MethodGet, memberPath+"/users", f.admin.AccessToken, "", "", nil))
			}
			initial := bindings()
			if len(initial) != 1 || initial[0].Status != "active" {
				t.Fatal("the provisioned member did not have one active binding")
			}
			userID := initial[0].UserID
			if policy == "shared" {
				f.client.send(t, http.MethodPatch, memberPath, f.admin.AccessToken, "application/json", "", map[string]string{"binding_policy": "shared"}).requireStatus(t, http.StatusOK)
				f.stepUp(t, "members.bindings.create", map[string]any{"space_id": f.spaceID, "member_id": memberID, "user_id": "usr_sso_http_owner"})
				f.client.send(t, http.MethodPost, memberPath+"/users", f.admin.AccessToken, "application/json", "", map[string]string{"user_id": "usr_sso_http_owner"}).requireStatus(t, http.StatusOK)
			}
			employeeLifecycleData[authorization.Grant](t, f.client.send(t, http.MethodPost, f.spacePath()+"/grants", f.admin.AccessToken, "application/json", "", map[string]any{
				"grantee": map[string]string{"member_id": memberID}, "permissions": []string{"auth.audit:read"}, "scope": "space",
			}))
			patchActive := func(active bool, version string) employeeLifecycleResponse {
				t.Helper()
				return f.client.send(t, http.MethodPatch, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "application/scim+json", version, map[string]any{
					"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
					"Operations": []map[string]any{{"op": "replace", "path": "active", "value": active}},
				})
			}
			inactive := patchActive(false, user.Meta.Version)
			inactive.requireStatus(t, http.StatusOK)
			if err := json.Unmarshal(inactive.body, &user); err != nil || user.Active || user.Meta.Version == "" {
				t.Fatal("directory user did not become inactive")
			}
			f.stepUp(t, "members.bindings.create", map[string]any{"space_id": f.spaceID, "member_id": memberID, "user_id": userID})
			f.client.send(t, http.MethodPost, memberPath+"/users", f.admin.AccessToken, "application/json", "", map[string]string{"user_id": userID}).requireStatus(t, http.StatusOK)
			if policy == "removed" {
				f.client.send(t, http.MethodPost, memberPath+"/remove", f.admin.AccessToken, "application/json", "", map[string]any{}).requireStatus(t, http.StatusOK)
				patchActive(true, user.Meta.Version).requireStatus(t, http.StatusConflict)
				current := f.client.send(t, http.MethodGet, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "", "", nil)
				current.requireStatus(t, http.StatusOK)
				var rejected scimTestResource
				if err := json.Unmarshal(current.body, &rejected); err != nil || rejected.Active || rejected.Meta.Version != user.Meta.Version {
					t.Fatal("removed-member reactivation changed the SCIM user or its version")
				}
				return
			}
			if policy == "single" {
				f.client.send(t, http.MethodPost, memberPath+"/suspend", f.admin.AccessToken, "application/json", "", map[string]any{}).requireStatus(t, http.StatusOK)
				patchActive(true, user.Meta.Version).requireStatus(t, http.StatusConflict)
				stillInactive := f.client.send(t, http.MethodGet, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "", "", nil)
				stillInactive.requireStatus(t, http.StatusOK)
				var rejected scimTestResource
				if err := json.Unmarshal(stillInactive.body, &rejected); err != nil || rejected.Active || rejected.Meta.Version != user.Meta.Version {
					t.Fatal("rejected reactivation changed the SCIM user or its version")
				}
				f.client.send(t, http.MethodPost, memberPath+"/resume", f.admin.AccessToken, "application/json", "", map[string]any{}).requireStatus(t, http.StatusOK)
			}

			f.stepUp(t, "assignment_rights.list", map[string]string{"space_id": f.spaceID})
			rights := employeeLifecycleData[[]authorization.AssignmentRight](t, f.client.send(t, http.MethodGet, f.spacePath()+"/assign-rights", f.admin.AccessToken, "", "", nil))
			revoked := 0
			for _, right := range rights {
				if right.HolderMemberID == f.ownerID {
					f.stepUp(t, "assignment_rights.revoke", map[string]string{"space_id": f.spaceID, "assignment_right_id": right.ID})
					f.client.send(t, http.MethodDelete, f.spacePath()+"/assign-rights/"+right.ID, f.admin.AccessToken, "", "", nil).requireStatus(t, http.StatusOK)
					revoked++
				}
			}
			if revoked == 0 {
				t.Fatal("the configurator's original assignment right was not found")
			}
			restored := patchActive(true, user.Meta.Version)
			restored.requireStatus(t, http.StatusOK)
			var current scimTestResource
			if err := json.Unmarshal(restored.body, &current); err != nil || !current.Active || current.Meta.Version == user.Meta.Version {
				t.Fatal("SCIM reactivation did not update the directory user")
			}
			bound := bindings()
			states := make(map[string]string, len(bound))
			for _, binding := range bound {
				states[binding.UserID] = binding.Status
			}
			wantCount := 1
			if policy == "shared" {
				wantCount = 2
				if states["usr_sso_http_owner"] != "active" {
					t.Error("reactivation changed the other user's shared binding")
				}
			}
			if len(bound) != wantCount || states[userID] != "active" {
				t.Fatal("reactivation changed or duplicated the existing binding")
			}
		})
	}
}

type scimTestMailbox struct{ messages chan string }

func (m scimTestMailbox) Send(ctx context.Context, _, _, body string) error {
	select {
	case m.messages <- body:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestSCIMRepeatedDeactivationRevokesNewSessionAndAgents(t *testing.T) {
	testSCIMRestoredBindingRevocation(t, http.MethodPatch)
}

func TestSCIMDeleteRevokesRestoredBinding(t *testing.T) {
	testSCIMRestoredBindingRevocation(t, http.MethodDelete)
}

func testSCIMRestoredBindingRevocation(t *testing.T, method string) {
	t.Helper()
	f := newSCIMRightsFixture(t)
	ctx := t.Context()
	st := f.sessions.Store
	f.sessions.Factors.StepUp = f.sessions
	mailbox := scimTestMailbox{messages: make(chan string, 1)}
	mailKey := make([]byte, 32)
	if _, err := rand.Read(mailKey); err != nil {
		t.Fatal(err)
	}
	mailer, err := mail.New(secret.New(string(mailKey)), st.Jobs, mailbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Jobs.RegisterEmailDelivery(mailer); err != nil {
		t.Fatal(err)
	}
	if err := st.Jobs.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Jobs.Stop(context.Background()) })
	accounts := &account.Service{Store: st, Passwords: security.DefaultPasswordHasher(), Sessions: f.sessions,
		Settings: &space.Service{Store: st}, Authorization: f.service.Authorization, Mailer: mailer}
	client := startEmployeeLifecycleEndpoint(t, accounts, f.service)
	user := f.provision(t, "Users", map[string]any{
		"externalId": "repeat-session", "userName": "repeat-session@example.test", "displayName": "Returning session", "active": true,
	})
	memberID := f.memberID(t, "Returning session")
	memberPath := f.spacePath() + "/members/" + memberID
	bound := employeeLifecycleData[[]authorization.Binding](t, f.client.send(t, http.MethodGet, memberPath+"/users", f.admin.AccessToken, "", "", nil))
	if len(bound) != 1 || bound[0].UserID == "" {
		t.Fatal("SCIM user omitted its binding")
	}
	userID := bound[0].UserID
	employeeLifecycleData[authorization.Grant](t, f.client.send(t, http.MethodPost, f.spacePath()+"/grants", f.admin.AccessToken, "application/json", "", map[string]any{
		"grantee": map[string]string{"member_id": memberID}, "permissions": []string{"auth.agents:create", "auth.members:read"}, "scope": "space",
	}))
	client.send(t, http.MethodPost, "/v1/auth/password/forgot", "", "application/json", "", map[string]string{"email": "repeat-session@example.test"}).requireStatus(t, http.StatusOK)
	var reset string
	select {
	case body := <-mailbox.messages:
		reset = strings.TrimSpace(strings.TrimPrefix(body, "Enter this password reset token in EvenRel: "))
	case <-time.After(30 * time.Second):
		t.Fatal("test mailbox did not receive a password reset")
	}
	if !strings.HasPrefix(reset, "pr_") {
		t.Fatal("test mailbox omitted a password reset token")
	}
	passwordBytes := make([]byte, 32)
	if _, err := rand.Read(passwordBytes); err != nil {
		t.Fatal(err)
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	client.send(t, http.MethodPost, "/v1/auth/password/reset", "", "application/json", "", map[string]string{"token": reset, "password": password}).requireStatus(t, http.StatusOK)
	userPath := f.scimPath() + "/Users/" + user.ID
	patch := func(version string) employeeLifecycleResponse {
		t.Helper()
		return f.client.send(t, http.MethodPatch, userPath, f.directory.Token.Value(), "application/scim+json", version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
		})
	}
	inactive := patch(user.Meta.Version)
	inactive.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(inactive.body, &user); err != nil || user.Active {
		t.Fatal("SCIM employee was not deactivated")
	}
	f.stepUp(t, "members.bindings.create", map[string]any{"space_id": f.spaceID, "member_id": memberID, "user_id": userID})
	f.client.send(t, http.MethodPost, memberPath+"/users", f.admin.AccessToken, "application/json", "", map[string]string{"user_id": userID}).requireStatus(t, http.StatusOK)
	challenge := employeeLifecycleData[account.SignInChallenge](t, client.send(t, http.MethodPost, "/v1/auth/sign-in", "", "application/json", "", map[string]string{"email": "repeat-session@example.test", "space_id": f.spaceID}))
	login := employeeLifecycleData[account.AuthResult](t, client.send(t, http.MethodPost, "/v1/auth/sign-in/"+challenge.AttemptID, "", "application/json", "", map[string]string{"password": password}))
	if login.Tokens == nil {
		t.Fatal("employee could not sign in through the restored binding")
	}
	tokens := *login.Tokens
	client.send(t, http.MethodGet, "/v1/me/members", tokens.AccessToken, "", "", nil).requireStatus(t, http.StatusOK)
	factor := map[string]string{"kind": "totp", "name": "employee"}
	client.send(t, http.MethodPost, "/v1/auth/step-up", tokens.AccessToken, "application/json", "", map[string]any{"operation": "me.factors.create", "password": password, "request": factor}).requireStatus(t, http.StatusOK)
	enrollment := employeeLifecycleData[struct {
		Secret string `json:"secret"`
	}](t, client.send(t, http.MethodPost, "/v1/me/factors", tokens.AccessToken, "application/json", "", factor))
	code, err := totp.GenerateCode(enrollment.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Second)
	request := map[string]any{"name": "Rebound employee agent", "expires_at": expires, "source": "manual"}
	client.send(t, http.MethodPost, "/v1/auth/step-up", tokens.AccessToken, "application/json", "", map[string]any{"operation": "me.agents.create", "mfa_code": code, "request": request}).requireStatus(t, http.StatusOK)
	type createdAgent struct {
		Agent agent.Agent `json:"agent"`
		Key   string      `json:"agent_key"`
	}
	parent := employeeLifecycleData[createdAgent](t, client.send(t, http.MethodPost, "/v1/me/agents", tokens.AccessToken, "application/json", "", request))
	client.send(t, http.MethodPut, "/v1/me/agents/"+parent.Agent.ID+"/grants", tokens.AccessToken, "application/json", "", map[string]any{"permissions": []string{"auth.agents:create", "auth.members:read"}, "scope": "space"}).requireStatus(t, http.StatusOK)
	parentTicket := exchangeEmployeeAgent(t, client, employeeAgentKeyGrant(parent.Key, security.DefaultApplicationAudience))
	child := employeeLifecycleData[createdAgent](t, client.send(t, http.MethodPost, "/v1/me/agents", parentTicket, "application/json", "", map[string]any{"name": "Rebound delegate", "source": "delegation", "expires_at": expires.Add(-time.Minute)}))
	if parent.Key == "" || child.Key == "" {
		t.Fatal("public Agent creation did not return test credentials")
	}
	client.send(t, http.MethodPut, "/v1/me/agents/"+child.Agent.ID+"/grants", parentTicket, "application/json", "", map[string]any{"permissions": []string{"auth.members:read"}, "scope": "space"}).requireStatus(t, http.StatusOK)
	childGrant := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {parentTicket},
		"actor_token": {child.Key}, "scope": {"auth.members:read"}, "resource": {security.DefaultApplicationAudience}}
	exchangeEmployeeAgent(t, client, childGrant)
	employeeLifecycleData[authorization.Grant](t, f.client.send(t, http.MethodPost, f.spacePath()+"/grants", f.admin.AccessToken, "application/json", "", map[string]any{
		"grantee": map[string]string{"member_id": f.ownerID}, "permissions": []string{"auth.agents:create", "auth.audit:read"}, "scope": "space",
	}))
	siblingRequest := map[string]any{"name": "Independent admin agent", "expires_at": expires, "source": "manual"}
	f.stepUp(t, "me.agents.create", siblingRequest)
	sibling := employeeLifecycleData[createdAgent](t, client.send(t, http.MethodPost, "/v1/me/agents", f.admin.AccessToken, "application/json", "", siblingRequest))
	exchangeEmployeeAgent(t, client, employeeAgentKeyGrant(sibling.Key, security.DefaultApplicationAudience))
	mutate := func() employeeLifecycleResponse {
		t.Helper()
		if method == http.MethodDelete {
			return f.client.send(t, http.MethodDelete, userPath, f.directory.Token.Value(), "", user.Meta.Version, nil)
		}
		return patch(user.Meta.Version)
	}
	events := func(action string) []audit.Event {
		t.Helper()
		return employeeLifecycleData[[]audit.Event](t, f.client.send(t, http.MethodGet, f.spacePath()+"/audit-logs?action="+action,
			f.admin.AccessToken, "", "", nil))
	}
	if _, err := st.Pool.Exec(ctx, `CREATE FUNCTION reject_repeat_agent_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action IN ('scim.user.update', 'scim.user.delete') THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER reject_repeat_agent_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_repeat_agent_audit()`); err != nil {
		t.Fatal(err)
	}
	mutate().requireStatus(t, http.StatusServiceUnavailable)
	client.send(t, http.MethodGet, "/v1/me/members", tokens.AccessToken, "", "", nil).requireStatus(t, http.StatusOK)
	exchangeEmployeeAgent(t, client, employeeAgentKeyGrant(parent.Key, security.DefaultApplicationAudience))
	exchangeEmployeeAgent(t, client, childGrant)
	if method == http.MethodDelete {
		current := f.client.send(t, http.MethodGet, userPath, f.directory.Token.Value(), "", "", nil)
		current.requireStatus(t, http.StatusOK)
		if current.etag != user.Meta.Version || len(events("scim.user.delete")) != 0 || len(events("agent.binding.suspend")) != 0 {
			t.Fatal("a failed delete changed the directory resource or left successful revocation audit")
		}
	}
	if _, err := st.Pool.Exec(ctx, `ALTER TABLE audit_logs DISABLE TRIGGER reject_repeat_agent_audit`); err != nil {
		t.Fatal(err)
	}
	response := mutate()
	if method == http.MethodDelete {
		response.requireStatus(t, http.StatusNoContent)
		f.client.send(t, http.MethodGet, userPath, f.directory.Token.Value(), "", "", nil).requireStatus(t, http.StatusNotFound)
		mutate().requireStatus(t, http.StatusNotFound)
		deleted, suspended := events("scim.user.delete"), events("agent.binding.suspend")
		if len(deleted) != 1 || len(suspended) != 1 {
			t.Fatal("SCIM deletion did not record exactly one deletion and one subtree suspension")
		}
		if deleted[0].ActorType != "directory" || deleted[0].ActorID != f.directory.ID || deleted[0].MemberID != memberID ||
			deleted[0].ResourceType != "directory_user" || deleted[0].ResourceID != user.ID || deleted[0].Outcome != "success" ||
			suspended[0].ActorID != f.directory.ID || suspended[0].MemberID != parent.Agent.ID ||
			suspended[0].PolicyVersion != deleted[0].PolicyVersion {
			t.Fatal("SCIM deletion and subtree suspension did not preserve their authority and policy version")
		}
	} else {
		response.requireStatus(t, http.StatusOK)
		if response.etag != user.Meta.Version {
			t.Fatal("repeated deactivation changed the unchanged directory resource")
		}
	}
	client.send(t, http.MethodGet, "/v1/me/members", tokens.AccessToken, "", "", nil).requireStatus(t, http.StatusUnauthorized)
	client.send(t, http.MethodPost, "/v1/auth/refresh", "", "application/json", "", map[string]string{"refresh_token": tokens.RefreshToken}).requireStatus(t, http.StatusBadRequest)
	client.send(t, http.MethodPost, "/oauth/token", "", "application/x-www-form-urlencoded", "", employeeAgentKeyGrant(parent.Key, security.DefaultApplicationAudience)).requireStatus(t, http.StatusBadRequest)
	client.send(t, http.MethodPost, "/oauth/token", "", "application/x-www-form-urlencoded", "", childGrant).requireStatus(t, http.StatusBadRequest)
	exchangeEmployeeAgent(t, client, employeeAgentKeyGrant(sibling.Key, security.DefaultApplicationAudience))
}

func TestSCIMRepeatedDeactivationRevokesRestoredBinding(t *testing.T) {
	f := newSCIMRightsFixture(t)
	user := f.provision(t, "Users", map[string]any{
		"externalId": "repeat-offboarding", "userName": "repeat-offboarding@example.test", "displayName": "Offboarded worker", "active": true,
	})
	memberID := f.memberID(t, "Offboarded worker")
	memberPath := f.spacePath() + "/members/" + memberID
	bindings := func() []authorization.Binding {
		t.Helper()
		return employeeLifecycleData[[]authorization.Binding](t, f.client.send(t, http.MethodGet, memberPath+"/users", f.admin.AccessToken, "", "", nil))
	}
	initial := bindings()
	if len(initial) != 1 || initial[0].Status != "active" {
		t.Fatal("employee did not have an active binding")
	}
	userID := initial[0].UserID
	patch := func(version string) employeeLifecycleResponse {
		t.Helper()
		return f.client.send(t, http.MethodPatch, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "application/scim+json", version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
		})
	}
	inactive := patch(user.Meta.Version)
	inactive.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(inactive.body, &user); err != nil || user.Active {
		t.Fatal("employee was not deactivated")
	}
	version := user.Meta.Version
	f.stepUp(t, "members.bindings.create", map[string]any{"space_id": f.spaceID, "member_id": memberID, "user_id": userID})
	f.client.send(t, http.MethodPost, memberPath+"/users", f.admin.AccessToken, "application/json", "", map[string]string{"user_id": userID}).requireStatus(t, http.StatusOK)
	if restored := bindings(); len(restored) != 1 || restored[0].Status != "active" {
		t.Fatal("administrator did not restore the binding")
	}
	profile := f.client.send(t, http.MethodPatch, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "application/scim+json", version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "displayName", "value": "Updated worker"}},
	})
	profile.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(profile.body, &user); err != nil || user.Active || user.Meta.Version == version {
		t.Fatal("profile update did not commit while the directory user was inactive")
	}
	version = user.Meta.Version
	if restored := bindings(); len(restored) != 1 || restored[0].Status != "active" {
		t.Fatal("an unrelated profile update revoked the restored binding")
	}
	patch(`W/"999"`).requireStatus(t, http.StatusPreconditionFailed)
	if restored := bindings(); len(restored) != 1 || restored[0].Status != "active" {
		t.Fatal("stale directory version changed the binding")
	}
	audits := func() int {
		t.Helper()
		response := f.client.send(t, http.MethodGet, f.spacePath()+"/audit-logs?action=scim.user.update", f.admin.AccessToken, "", "", nil)
		response.requireStatus(t, http.StatusOK)
		var page struct{ Data []json.RawMessage }
		if err := json.Unmarshal(response.body, &page); err != nil {
			t.Fatal("invalid audit response")
		}
		return len(page.Data)
	}
	beforeAudits := audits()
	if _, err := f.sessions.Store.Pool.Exec(t.Context(), `CREATE FUNCTION reject_repeat_offboarding() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action='scim.user.update' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER reject_repeat_offboarding BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_repeat_offboarding()`); err != nil {
		t.Fatal(err)
	}
	patch(version).requireStatus(t, http.StatusServiceUnavailable)
	if restored := bindings(); len(restored) != 1 || restored[0].Status != "active" {
		t.Fatal("audit failure did not roll back repeated deactivation")
	}
	if audits() != beforeAudits {
		t.Fatal("audit failure retained a successful deactivation event")
	}
	if _, err := f.sessions.Store.Pool.Exec(t.Context(), `ALTER TABLE audit_logs DISABLE TRIGGER reject_repeat_offboarding`); err != nil {
		t.Fatal(err)
	}
	response := patch(version)
	response.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(response.body, &user); err != nil || user.Active || user.Meta.Version != version {
		t.Fatal("repeated deactivation changed the directory resource version")
	}
	if after := bindings(); len(after) != 1 || after[0].Status != "revoked" {
		t.Fatal("repeated deactivation did not revoke the restored binding")
	}
	if audits() != beforeAudits+1 {
		t.Fatal("restored binding revocation did not record one successful event")
	}
	patch(version).requireStatus(t, http.StatusOK)
	if audits() != beforeAudits+1 {
		t.Fatal("retry after revocation wrote another successful event")
	}
}
