package principal

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/approval"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/pquerna/otp/totp"
)

func TestApprovalPrincipalHTTPInboxStepUpAndUserOnlyDecision(t *testing.T) {
	ctx := context.Background()
	st, authz, owner, spaceID, sessions, signer := newPrincipalFixture(t)
	agents := &agent.Service{Store: st}
	createdAgent, _, err := agents.Create(ctx, agent.CreateInput{
		OwnerMemberID: owner.ID, CreatedByUser: "usr_principal_actor",
		Name: "approval-principal-agent", ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	seedTestInlineGrant(t, st, spaceID, owner.ID, createdAgent.ID, "auth.bindings:manage")
	approvals := &approval.Service{Store: st, Authorization: authz, StepUp: sessions}
	digest := sha256.Sum256([]byte("approval principal request"))
	first, err := approvals.CreateBusiness(ctx, "key_principal_approval", createdAgent.ID,
		"auth.bindings:manage", approval.Resource{Type: "invoice", ID: "inv_first", SpaceID: spaceID}, digest[:], "First request")
	if err != nil {
		t.Fatal(err)
	}
	second, err := approvals.CreateBusiness(ctx, "key_principal_approval", createdAgent.ID,
		"auth.bindings:manage", approval.Resource{Type: "invoice", ID: "inv_second", SpaceID: spaceID}, digest[:], "Second request")
	if err != nil {
		t.Fatal(err)
	}
	factors := &factor.Service{Store: st, DataKey: secret.New(strings.Repeat("d", 32))}
	sessions.Factors = factors
	enrollment, err := factors.BeginTOTP(ctx, "usr_principal_actor", "principal-actor@example.test")
	if err != nil {
		t.Fatal(err)
	}
	userTokens, err := sessions.CreateForMember(ctx, "usr_principal_actor", owner.ID, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	agentTokens, err := sessions.CreateAgentAccess(ctx, createdAgent.ID, spaceID, security.DefaultApplicationAudience)
	if err != nil {
		t.Fatal(err)
	}
	api := &API{Authorization: authz, Sessions: sessions, Signer: signer, Agents: agents, Approvals: approvals}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("principal approval test", "1.0.0")))
	handler := route.Middleware(route.Principal, mux)
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	const historyPath = "/v1/approvals?view=history"
	for _, path := range []string{"/v1/approvals", historyPath, "/v1/approvals/" + first.ID, "/v1/approvals/" + first.ID + "/approve"} {
		method := http.MethodGet
		if strings.HasSuffix(path, "/approve") {
			method = http.MethodPost
		}
		denied := request(method, path, agentTokens.AccessToken, "")
		if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "USER_ACCOUNT_REQUIRED") {
			t.Fatalf("Agent %s = %d %s", path, denied.Code, denied.Body.String())
		}
	}
	for _, path := range []string{"/v1/approvals?view=all", "/v1/approvals/apr_short", "/v1/approvals/apr_8" + first.ID[5:], "/v1/approvals/apr_0" + strings.Repeat("I", 25)} {
		response := request(http.MethodGet, path, userTokens.AccessToken, "")
		if response.Code != http.StatusBadRequest && response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid history request %s returned %d", path, response.Code)
		}
	}
	detail := func(id, status string) approval.InboxRequest {
		t.Helper()
		response := request(http.MethodGet, "/v1/approvals/"+id, userTokens.AccessToken, "")
		var out approvalDetailOutput
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out.Body) != nil ||
			out.Body.Data.ID != id || out.Body.Data.Status != status || out.Body.Data.ExecutionStatus != "unknown" ||
			len(out.Body.Data.DelegationChain) != 2 || strings.Contains(response.Body.String(), "decided_by_user_id") {
			t.Fatalf("expected %s history, got HTTP %d, status %q", status, response.Code, out.Body.Data.Status)
		}
		return out.Body.Data
	}
	if pending := detail(first.ID, "pending"); pending.DecidedAt != nil || pending.ApprovedExpiresAt != nil || pending.ConsumedAt != nil {
		t.Fatal("pending request has a decision")
	}
	_, otherMember, err := authz.CreateSpace(ctx, "usr_principal_actor", "Other approval Space", "other-approval-space")
	if err != nil {
		t.Fatal(err)
	}
	for _, memberID := range []string{"", otherMember.ID} {
		other, err := sessions.CreateForMember(ctx, "usr_principal_actor", memberID, nil, "test", 1)
		if err != nil {
			t.Fatal(err)
		}
		row := request(http.MethodGet, "/v1/approvals/"+first.ID, other.AccessToken, "")
		list := request(http.MethodGet, historyPath, other.AccessToken, "")
		if row.Code != http.StatusNotFound || !strings.Contains(row.Body.String(), "NOT_FOUND") ||
			list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"data":[]`) {
			t.Fatalf("another selected member saw the approval: detail %d, list %d", row.Code, list.Code)
		}
	}
	inbox := request(http.MethodGet, "/v1/approvals", userTokens.AccessToken, "")
	if inbox.Code != http.StatusOK || !strings.Contains(inbox.Body.String(), first.ID) || !strings.Contains(inbox.Body.String(), second.ID) {
		t.Fatalf("user inbox = %d %s", inbox.Code, inbox.Body.String())
	}
	var inboxBody struct {
		Data []struct {
			DelegationChain []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"delegation_chain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(inbox.Body.Bytes(), &inboxBody); err != nil {
		t.Fatal(err)
	}
	for _, item := range inboxBody.Data {
		if len(item.DelegationChain) != 2 || item.DelegationChain[0].ID != createdAgent.ID || item.DelegationChain[0].Name != createdAgent.Name || item.DelegationChain[0].Type != "agent" || item.DelegationChain[1].ID != owner.ID || item.DelegationChain[1].Type != "human" {
			t.Fatalf("approval inbox omitted the Agent identity or human owner: %+v", item.DelegationChain)
		}
	}
	withoutProof := request(http.MethodPost, "/v1/approvals/"+first.ID+"/approve", userTokens.AccessToken, "")
	if withoutProof.Code != http.StatusForbidden || !strings.Contains(withoutProof.Body.String(), "STEP_UP_REQUIRED") {
		t.Fatalf("approval without step-up = %d %s", withoutProof.Code, withoutProof.Body.String())
	}
	stepUp := func(token string, key secret.String, approvalID, operation string) {
		t.Helper()
		code, err := totp.GenerateCode(key.Value(), time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{
			"mfa_code": code, "operation": operation, "request": map[string]any{"approval_id": approvalID},
		})
		if err != nil {
			t.Fatal(err)
		}
		response := request(http.MethodPost, "/v1/auth/step-up", token, string(body))
		if response.Code != http.StatusOK {
			t.Fatalf("step-up for %s = %d %s", operation, response.Code, response.Body.String())
		}
	}
	stepUp(userTokens.AccessToken, enrollment.Secret, first.ID, "approvals.approve")
	wrongRequest := request(http.MethodPost, "/v1/approvals/"+second.ID+"/approve", userTokens.AccessToken, "")
	if wrongRequest.Code != http.StatusForbidden || !strings.Contains(wrongRequest.Body.String(), "STEP_UP_REQUIRED") {
		t.Fatalf("step-up accepted different approval = %d %s", wrongRequest.Code, wrongRequest.Body.String())
	}
	approved := request(http.MethodPost, "/v1/approvals/"+first.ID+"/approve", userTokens.AccessToken, "")
	if approved.Code != http.StatusOK || !strings.Contains(approved.Body.String(), `"status":"approved"`) {
		t.Fatalf("approval decision = %d %s", approved.Code, approved.Body.String())
	}
	if !principalStepUpOperation("approvals.reject") {
		t.Fatal("approval rejection is not accepted by the step-up endpoint")
	}
	seedStepUpProof(t, st, userTokens.SessionID, "approvals.reject", map[string]any{"approval_id": second.ID})
	rejected := request(http.MethodPost, "/v1/approvals/"+second.ID+"/reject", userTokens.AccessToken, "")
	if rejected.Code != http.StatusOK || !strings.Contains(rejected.Body.String(), `"status":"rejected"`) {
		t.Fatalf("rejection decision = %d %s", rejected.Code, rejected.Body.String())
	}
	after := request(http.MethodGet, "/v1/approvals", userTokens.AccessToken, "")
	if after.Code != http.StatusOK || strings.Contains(after.Body.String(), first.ID) || strings.Contains(after.Body.String(), second.ID) {
		t.Fatalf("decided requests remain in inbox = %d %s", after.Code, after.Body.String())
	}
	var count int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM approval_requests WHERE id IN ($1, $2) AND decided_by_user_id = $3`, first.ID, second.ID, "usr_principal_actor").Scan(&count); err != nil || count != 2 {
		t.Fatalf("approval decisions = %d, %v", count, err)
	}
	auditCount := func() int {
		t.Helper()
		var n int
		if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeRead := auditCount()
	row := detail(first.ID, "approved")
	if row.DecidedAt == nil || row.ApprovedExpiresAt == nil || row.ApprovedExpiresAt.Sub(*row.DecidedAt) != 15*time.Minute || row.ConsumedAt != nil {
		t.Fatal("incorrect approval use window")
	}
	if denied := detail(second.ID, "rejected"); denied.DecidedAt == nil || denied.ApprovedExpiresAt != nil || denied.ConsumedAt != nil {
		t.Fatal("incorrect rejection timestamps")
	}
	list := request(http.MethodGet, historyPath, userTokens.AccessToken, "")
	var history approvalListOutput
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &history.Body) != nil ||
		len(history.Body.Data) != 2 || history.Body.Data[0].ID != second.ID || history.Body.Data[1].ID != first.ID || auditCount() != beforeRead {
		t.Fatalf("incorrect or mutating approval history HTTP %d", list.Code)
	}
	decision, _, err := authz.CheckBusiness(ctx, authorization.CheckRequest{
		MemberID: createdAgent.ID, Permission: first.Action, ResourceSpace: spaceID,
	}, first.Resource.Type, first.Resource.ID)
	if err != nil || decision.Effect != engine.Allow {
		t.Fatalf("read consumed the approval: %v, %v", decision.Code, err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE approval_requests SET expires_at = now() - interval '1 hour',
		approved_expires_at = CASE WHEN status = 'consumed' THEN now() - interval '1 minute' END
		WHERE id IN ($1,$2)`, first.ID, second.ID); err != nil {
		t.Fatal(err)
	}
	beforeRead = auditCount()
	for range 2 {
		if consumed := detail(first.ID, "consumed"); consumed.ConsumedAt == nil || consumed.DecidedAt == nil || consumed.ApprovedExpiresAt == nil {
			t.Fatal("missing consumption timestamps")
		}
		detail(second.ID, "rejected")
		if history := request(http.MethodGet, historyPath, userTokens.AccessToken, ""); history.Code != http.StatusOK ||
			!strings.Contains(history.Body.String(), `"status":"consumed"`) || auditCount() != beforeRead {
			t.Fatal("history changed the consumed approval or its audit")
		}
	}

	t.Run("shared owner accepts a decision from another active binding", func(t *testing.T) {
		const creator, reviewer = "usr_principal_actor", "usr_shared_reviewer"
		const email = "shared-reviewer@example.test"
		if _, err := st.Pool.Exec(ctx, `INSERT INTO users (id, email, email_normalized, password_hash, status)
			VALUES ($1, $2, $2, 'test-password-hash', 'active')`, reviewer, email); err != nil {
			t.Fatal(err)
		}
		shared, err := authz.CreateMember(ctx, owner.ID, creator, spaceID, "Shared approver", "human", "shared")
		if err != nil {
			t.Fatal(err)
		}
		if err := authz.BindUser(ctx, owner.ID, spaceID, shared.ID, reviewer); err != nil {
			t.Fatal(err)
		}
		delegate, _, err := agents.Create(ctx, agent.CreateInput{
			OwnerMemberID: shared.ID, CreatedByUser: creator, Name: "shared-approval-agent", ExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{shared.ID, delegate.ID} {
			seedTestInlineGrant(t, st, spaceID, owner.ID, id, "auth.bindings:manage")
		}
		item, err := approvals.CreateBusiness(ctx, "key_principal_approval", delegate.ID,
			"auth.bindings:manage", approval.Resource{Type: "invoice", ID: "inv_shared", SpaceID: spaceID}, digest[:], "Shared request")
		if err != nil {
			t.Fatal(err)
		}
		reviewerFactor, err := factors.BeginTOTP(ctx, reviewer, email)
		if err != nil {
			t.Fatal(err)
		}
		creatorSession, err := sessions.CreateForMember(ctx, creator, shared.ID, nil, "test", 1)
		if err != nil {
			t.Fatal(err)
		}
		reviewerSession, err := sessions.CreateForMember(ctx, reviewer, shared.ID, nil, "test", 1)
		if err != nil {
			t.Fatal(err)
		}
		path := "/v1/approvals/" + item.ID
		checkDetail := func(token, status string) {
			t.Helper()
			response := request(http.MethodGet, path, token, "")
			var out approvalDetailOutput
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out.Body) != nil ||
				out.Body.Data.ID != item.ID || out.Body.Data.Status != status || strings.Contains(response.Body.String(), reviewer) {
				t.Fatalf("shared history: HTTP %d, status %q", response.Code, out.Body.Data.Status)
			}
		}
		for _, token := range []string{creatorSession.AccessToken, reviewerSession.AccessToken} {
			inbox := request(http.MethodGet, "/v1/approvals", token, "")
			if inbox.Code != http.StatusOK || !strings.Contains(inbox.Body.String(), item.ID) {
				t.Fatalf("shared owner missing from inbox: HTTP %d", inbox.Code)
			}
			checkDetail(token, "pending")
		}
		stepUp(reviewerSession.AccessToken, reviewerFactor.Secret, item.ID, "approvals.approve")
		approved := request(http.MethodPost, path+"/approve", reviewerSession.AccessToken, "")
		if approved.Code != http.StatusOK || !strings.Contains(approved.Body.String(), `"status":"approved"`) {
			t.Fatalf("approval by another binding: HTTP %d", approved.Code)
		}
		checkDetail(creatorSession.AccessToken, "approved")
		checkDetail(reviewerSession.AccessToken, "approved")
		seedStepUpProof(t, st, creatorSession.SessionID, "approvals.reject", map[string]any{"approval_id": item.ID})
		replay := request(http.MethodPost, path+"/reject", creatorSession.AccessToken, "")
		if replay.Code != http.StatusConflict || !strings.Contains(replay.Body.String(), "CONFLICT") {
			t.Fatalf("second decision on shared approval: HTTP %d", replay.Code)
		}
		var decidedBy string
		if err := st.Pool.QueryRow(ctx, `SELECT decided_by_user_id FROM approval_requests WHERE id = $1`, item.ID).Scan(&decidedBy); err != nil || decidedBy != reviewer {
			t.Fatalf("approval not attributed to the deciding user: %v", err)
		}
		if err := authz.UnbindUser(ctx, owner.ID, spaceID, shared.ID, reviewer); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"/v1/approvals", historyPath, path} {
			out := request(http.MethodGet, target, reviewerSession.AccessToken, "")
			if out.Code != http.StatusUnauthorized || strings.Contains(out.Body.String(), item.ID) {
				t.Fatalf("removed binding saw shared approval: HTTP %d", out.Code)
			}
		}
		checkDetail(creatorSession.AccessToken, "approved")
	})

	t.Run("a local account without enterprise admission cannot approve", func(t *testing.T) {
		const userID = "usr_principal_actor"
		pending, err := approvals.CreateBusiness(ctx, "key_principal_approval", createdAgent.ID,
			"auth.bindings:manage", approval.Resource{Type: "invoice", ID: "inv_managed", SpaceID: spaceID}, digest[:], "Managed request")
		if err != nil {
			t.Fatal(err)
		}
		unbound, err := sessions.CreateForMember(ctx, userID, "", nil, "", 1)
		if err != nil {
			t.Fatal(err)
		}
		admin := authorization.WithHumanActor(ctx, owner.ID, userID)
		enterpriseSvc := &enterprise.Service{Store: st, Authorization: authz, DataKey: factors.DataKey}
		connection, err := enterpriseSvc.CreateConnection(admin, owner.ID, spaceID, enterprise.ConnectionInput{
			Name: "Managed approval", Provider: "oidc", Issuer: "https://idp.example.test", ClientID: "approval-test",
			ClientSecret: "test-secret", RedirectURI: "https://auth.test/v1/sso/{connection_id}/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		domain, err := enterpriseSvc.CreateDomain(admin, owner.ID, spaceID,
			enterprise.DomainInput{Domain: "example.test", ConnectionID: connection.ID, ForceSSO: true})
		if err != nil {
			t.Fatal(err)
		}
		enterpriseSvc.DNSResolver = principalTXTResolver{values: []string{domain.VerificationToken}}
		if err := enterpriseSvc.VerifyDomain(admin, owner.ID, spaceID, domain.ID); err != nil {
			t.Fatal(err)
		}
		sessions.SpaceSignInPolicy = enterpriseSvc
		for _, path := range []string{historyPath, "/v1/approvals/" + pending.ID} {
			if response := request(http.MethodGet, path, userTokens.AccessToken, ""); response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), pending.ID) {
				t.Fatalf("member without SSO admission saw approval history: HTTP %d", response.Code)
			}
		}
		inbox := request(http.MethodGet, "/v1/approvals", unbound.AccessToken, "")
		if inbox.Code != http.StatusOK || strings.Contains(inbox.Body.String(), pending.ID) {
			t.Fatalf("account-only session saw managed approval: HTTP %d", inbox.Code)
		}
		seedStepUpProof(t, st, unbound.SessionID, "approvals.approve", map[string]any{"approval_id": pending.ID})
		decision := request(http.MethodPost, "/v1/approvals/"+pending.ID+"/approve", unbound.AccessToken, "")
		if decision.Code != http.StatusUnauthorized || !strings.Contains(decision.Body.String(), "UNAUTHENTICATED") {
			t.Fatalf("account-only session reached managed approval decision: HTTP %d", decision.Code)
		}
	})
}
