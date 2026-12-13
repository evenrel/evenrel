package principal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/security"
)

func agentListHandler(api *API) http.Handler {
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("Agent owner summary", "1.0.0")))
	return mux
}

func readOwnedAgents(ctx context.Context, handler http.Handler, token string) *httptest.ResponseRecorder {
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/me/agents", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestOwnedAgentSummaryUsesIssuedExpiryAndDirectGrants(t *testing.T) {
	ctx := t.Context()
	st, authz, owner, spaceID, sessions, signer := newPrincipalFixture(t)
	agents := &agent.Service{Store: st}
	handler := agentListHandler(&API{Authorization: authz, Sessions: sessions, Signer: signer, Agents: agents})
	user, err := sessions.CreateForMember(ctx, "usr_principal_actor", owner.ID, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	parent, key, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: owner.ID, Name: "reader", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	child, childKey, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: parent.ID, Name: "nested", ExpiresAt: parent.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	otherSpace, otherOwner, err := authz.CreateSpace(ctx, "usr_principal_actor", "Other customer", "other-owner")
	if err != nil {
		t.Fatal(err)
	}
	other, otherKey, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: otherOwner.ID, Name: "other", ExpiresAt: parent.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context) agent.OwnedAgent {
		t.Helper()
		response := readOwnedAgents(ctx, handler, user.AccessToken)
		for _, private := range []string{child.ID, childKey, other.ID, otherKey, otherSpace.ID, key, user.AccessToken, "ply_ag_", "secret_hash", "prefix", "family_id"} {
			if strings.Contains(response.Body.String(), private) {
				t.Fatal("Agent list leaked a secret or another owner's data")
			}
		}
		var out agentsListOutput
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out.Body) != nil || len(out.Body.Data) != 1 || out.Body.Data[0].ID != parent.ID {
			t.Fatalf("direct Agent list failed with status %d", response.Code)
		}
		return out.Body.Data[0]
	}
	initial := read(ctx).OwnerSummary
	if initial == nil || initial.CredentialKind != "key" || initial.CredentialStatus != "active" || initial.CredentialExpiresAt == nil ||
		initial.OnlineRevocation != "next_request" || initial.LatestAccessTokenExpiry != nil || initial.DirectGrants == nil || len(*initial.DirectGrants) != 0 {
		t.Fatalf("unexpected fresh credential summary: %+v", initial)
	}
	if read(authorization.WithTokenScopes(ctx, owner.ID, []string{"self:read"})).OwnerSummary != nil {
		t.Fatal("restricted owner token received an Agent summary")
	}
	seedTestInlineGrant(t, st, spaceID, owner.ID, parent.ID, "self:read")
	role, err := authz.CreateRole(ctx, owner.ID, spaceID, "Reviewer", "", []string{"auth.members:read"})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := authz.CreateGrant(ctx, owner.ID, spaceID, parent.ID, role.ID, "space", spaceID)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := sessions.CreateAgentAccess(ctx, parent.ID, spaceID, security.DefaultApplicationAudience)
	if err != nil {
		t.Fatal(err)
	}
	claims, valid, err := sessions.Introspect(ctx, issued.AccessToken, security.DefaultApplicationAudience)
	if err != nil || !valid {
		t.Fatal("new Agent access token was not usable")
	}
	restricted, err := sessions.CreateAgentDelegatedAccess(ctx, parent.ID, spaceID, security.DefaultApplicationAudience, owner.ID, []string{"self:read"}, time.Now().Add(25*time.Second).Unix())
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{issued.AccessToken, restricted.AccessToken} {
		response := readOwnedAgents(ctx, handler, token)
		if response.Code != 200 || !strings.Contains(response.Body.String(), child.ID) || strings.Contains(response.Body.String(), "owner_summary") {
			t.Fatalf("nested Agent list exposed private metadata or returned %d", response.Code)
		}
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE instance_settings SET access_token_ttl_seconds=300`); err != nil {
		t.Fatal(err)
	}
	summary := read(ctx).OwnerSummary
	if summary == nil || summary.AccessTokenTTLSeconds != 300 || summary.LatestAccessTokenExpiry == nil ||
		summary.LatestAccessTokenExpiry.Unix() != claims.ExpiresAt || summary.DirectGrants == nil || len(*summary.DirectGrants) != 2 {
		t.Fatalf("missing actual token expiry or direct grants: %+v", summary)
	}
	want := map[string]string{"self:read": "", "auth.members:read": role.ID}
	for _, entry := range *summary.DirectGrants {
		roleID, present := want[entry.Permission]
		if entry.Scope != "space" || entry.AnchorSpaceID != spaceID || entry.AnchorGroupID != "" || !present || entry.RoleID != roleID {
			t.Fatalf("incorrect direct grant: %+v", entry)
		}
		delete(want, entry.Permission)
	}
	if err := authz.RevokeGrant(ctx, owner.ID, spaceID, grant.ID); err != nil {
		t.Fatal(err)
	}
	if after := read(ctx).OwnerSummary; after.DirectGrants == nil || len(*after.DirectGrants) != 1 || (*after.DirectGrants)[0].RoleID != "" {
		t.Fatal("revoked role remained in the direct grant list")
	}
	group, err := authz.CreateGroup(ctx, owner.ID, spaceID, "Documents", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authz.ReplaceAgentGroupGrants(ctx, owner.ID, spaceID, parent.ID, []string{"auth.members:read"}, "group_tree", group.ID); err != nil {
		t.Fatal(err)
	}
	groupGrants := read(ctx).OwnerSummary.DirectGrants
	if groupGrants == nil || len(*groupGrants) != 1 || (*groupGrants)[0].Scope != "group_tree" ||
		(*groupGrants)[0].AnchorGroupID != group.ID || (*groupGrants)[0].AnchorSpaceID != "" {
		t.Fatal("group grant was missing its actual resource anchor")
	}
	if err := agents.Stop(ctx, owner.ID, parent.ID); err != nil {
		t.Fatal(err)
	}
	stopped := read(ctx)
	if stopped.Status != "suspended" || stopped.OwnerSummary.CredentialStatus != "revoked" ||
		stopped.OwnerSummary.LatestAccessTokenExpiry == nil || stopped.OwnerSummary.LatestAccessTokenExpiry.Unix() != claims.ExpiresAt {
		t.Fatal("stopping an Agent lost the offline window or retained its credential")
	}
	if _, active, err := sessions.Introspect(ctx, issued.AccessToken, security.DefaultApplicationAudience); err != nil || active {
		t.Fatal("online introspection accepted a stopped Agent")
	}
	if _, err := signer.Verify(issued.AccessToken, time.Now(), security.DefaultApplicationAudience); err != nil {
		t.Fatal("a previously signed JWT was not independently verifiable before exp")
	}
	if _, err := signer.Verify(issued.AccessToken, time.Unix(claims.ExpiresAt+1, 0), security.DefaultApplicationAudience); err == nil {
		t.Fatal("offline verification accepted a JWT past exp")
	}
}

func TestOwnedAgentSummaryRechecksVisibilityAndBindingAfterLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	st, authz, owner, spaceID, sessions, signer := newPrincipalFixture(t)
	agents := &agent.Service{Store: st}
	handler := agentListHandler(&API{Authorization: authz, Sessions: sessions, Signer: signer, Agents: agents})
	user, err := sessions.CreateForMember(ctx, "usr_principal_actor", owner.ID, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	created, _, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: owner.ID, Name: "private-agent"})
	if err != nil {
		t.Fatal(err)
	}
	seedTestInlineGrant(t, st, spaceID, owner.ID, created.ID, "auth.members:read")
	if _, err := sessions.CreateAgentAccess(ctx, created.ID, spaceID, security.DefaultApplicationAudience); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE permissions SET status='disabled' WHERE key='auth.grants:assign'`); err != nil {
		t.Fatal(err)
	}
	limited := readOwnedAgents(ctx, handler, user.AccessToken)
	if limited.Code != 200 || !strings.Contains(limited.Body.String(), "latest_access_token_expiry") ||
		strings.Contains(limited.Body.String(), "direct_grants") || strings.Contains(limited.Body.String(), "auth.members:read") {
		t.Fatal("grant visibility bypassed a disabled assignment permission")
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE permissions SET status='active' WHERE key='auth.grants:assign'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE permissions SET status='disabled' WHERE key IN ('auth.roles:manage','auth.audit:read')`); err != nil {
		t.Fatal(err)
	}
	response := readOwnedAgents(ctx, handler, user.AccessToken)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "owner_summary") ||
		strings.Contains(response.Body.String(), "direct_grants") || strings.Contains(response.Body.String(), "latest_access_token_expiry") ||
		strings.Contains(response.Body.String(), "auth.members:read") {
		t.Fatal("optional sections bypassed role or audit visibility")
	}
	barrier, err := st.BeginIdempotency(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = barrier.Rollback(context.Background()) }()
	if err := st.InTx(barrier.Context(ctx), func(q *db.Queries) error {
		if _, err := q.LockMemberForAuthorization(ctx, db.LockMemberForAuthorizationParams{ID: owner.ID}); err != nil {
			return err
		}
		return q.RevokeUserMember(ctx, db.RevokeUserMemberParams{UserID: "usr_principal_actor", MemberID: owner.ID})
	}); err != nil {
		t.Fatal(err)
	}
	completed := make(chan error, 1)
	go func() {
		response = readOwnedAgents(ctx, handler, user.AccessToken)
		completed <- fmt.Errorf("Agent list returned HTTP %d", response.Code)
	}()
	waitForGrantIdentityLock(t, ctx, st, completed)
	if err := barrier.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	<-completed
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "owner_summary") || strings.Contains(response.Body.String(), created.ID) {
		t.Fatalf("Agent list retained an unbound identity: %d", response.Code)
	}
}
