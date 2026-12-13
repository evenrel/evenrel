package main

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/operator"
	"github.com/evenrel/evenrel/internal/plane/server"
	"golang.org/x/oauth2"
)

type oauthInvoiceApprovalSetup struct {
	customer, publisher                                                                                         processSpaceAdmin
	customerFactor, appID, clientID, serverKey, projectID, parentID, parentToken, childID, childToken, childKey string
	rootGroupID                                                                                                 string
	secrets                                                                                                     []string
}

const (
	invoiceApprovalCallback  = "https://invoice.example.test/callback"
	invoiceApprovalScopes    = "invoice:read invoice:approve auth.agents:create"
	invoiceDelegationRequest = "req_invoice_delegate_reader"
)

func consentPublicInvoiceOAuth(t *testing.T, f *publicAuthProcess, customer processSpaceAdmin, clientID string, granted []string, requestID string) (code, verifier string, secrets []string) {
	t.Helper()
	state, nonce, verifier := f.random(), f.random(), oauth2.GenerateVerifier()
	query := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {invoiceApprovalCallback}, "resource": {clientID},
		"scope": {invoiceApprovalScopes}, "state": {state}, "nonce": {nonce},
		"code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)},
	}
	pending := f.request(f.peerURL, http.MethodGet, "/oauth/authorize?"+query.Encode(), customer.token, "", "", nil, http.StatusOK)
	var consent struct {
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(pending.body, &consent) != nil || consent.RequestID == "" {
		t.Fatal("OAuth consent request is missing")
	}
	accepted := f.request(f.principalURL, http.MethodPost, "/oauth/authorize", customer.token, "application/json", "",
		map[string]any{"request_id": consent.RequestID, "decision": "approve", "member_id": customer.memberID, "permissions": granted},
		http.StatusOK, http.Header{"X-Request-Id": {requestID}})
	var decision struct {
		RedirectTo string `json:"redirect_to"`
	}
	if json.Unmarshal(accepted.body, &decision) != nil {
		t.Fatal("invalid consent redirect")
	}
	redirect, err := url.Parse(decision.RedirectTo)
	if err != nil || redirect.User != nil || redirect.Fragment != "" || redirect.Scheme+"://"+redirect.Host+redirect.Path != invoiceApprovalCallback || redirect.Query().Get("state") != state || redirect.Query().Get("code") == "" {
		t.Fatal("OAuth consent did not redirect to the expected client with the original state")
	}
	code = redirect.Query().Get("code")
	return code, verifier, []string{state, nonce, verifier, consent.RequestID, code}
}

func setupPublicInvoiceApproval(t *testing.T, f *publicAuthProcess) oauthInvoiceApprovalSetup {
	t.Helper()
	const read, approve, delegate = "invoice:read", "invoice:approve", "auth.agents:create"
	const jsonType = "application/json"
	post := func(base, path, credential string, body any) publicProcessResponse {
		t.Helper()
		return f.request(base, http.MethodPost, path, credential, jsonType, "", body, http.StatusOK)
	}
	for _, item := range []struct {
		body     map[string]any
		approval string
	}{
		{map[string]any{"key": read}, "none"},
		{map[string]any{"key": approve, "risk": "critical", "principal_kinds": []string{"human", "agent", "application"}}, "required"},
	} {
		f.step(f.opsURL, f.operatorToken, f.operatorSecret, "ops.permissions.create", item.body)
		p := publicProcessData[operator.Permission](t, post(f.opsURL, "/ops/v1/permissions", f.operatorToken, item.body))
		if p.Key != item.body["key"] || p.Status != "active" || p.AgentApproval != item.approval {
			t.Fatal("invoice permission has incorrect catalog or approval state")
		}
	}
	publisher := f.registerSpaceAdmin(t, "publisher@example.test", "Invoice publisher", "invoice-publisher")
	customer := f.registerSpaceAdmin(t, "customer@example.test", "Invoice customer", "invoice-customer")
	if publisher.spaceID == customer.spaceID || publisher.userID == customer.userID || publisher.memberID == customer.memberID {
		t.Fatal("expected independent publisher and customer identities")
	}
	publisherFactor, customerFactor := publisher.enrollTOTP(), customer.enrollTOTP()
	consentScopes := strings.Fields(invoiceApprovalScopes)
	serverScopes := []string{"auth.authz:check", "auth.authz:explain", "auth.tokens:introspect", "auth.audit:write"}
	manifest := slices.Concat(consentScopes, serverScopes)
	grant := func(admin processSpaceAdmin, permissions []string) {
		t.Helper()
		post(f.principalURL, "/v1/spaces/"+admin.spaceID+"/grants", admin.token, map[string]any{
			"grantee": map[string]string{"member_id": admin.memberID}, "permissions": permissions, "scope": "space", "anchor_space_id": admin.spaceID,
		})
	}
	grant(publisher, []string{"auth.applications:manage"})
	grant(customer, slices.Concat([]string{"auth.applications:manage"}, consentScopes))

	register := map[string]any{"name": "Invoice SaaS", "visibility": "public", "redirect_uris": []string{invoiceApprovalCallback}, "manifest_permissions": manifest}
	proof := maps.Clone(register)
	proof["space_id"] = publisher.spaceID
	f.step(f.principalURL, publisher.token, publisherFactor, "applications.register", proof)
	app := publicProcessData[application.PublishedApplication](t, post(f.principalURL, "/v1/spaces/"+publisher.spaceID+"/applications", publisher.token, register))
	if app.ID == "" || app.ClientID == "" || app.SpaceID != publisher.spaceID || app.Visibility != "public" || app.ReviewStatus != "pending" || len(app.ManifestPermissions) != 0 {
		t.Fatal("public application did not begin with a pending review")
	}
	installPath := "/v1/spaces/" + customer.spaceID + "/installations"
	install := map[string]string{"application_id": app.ID}
	f.step(f.principalURL, customer.token, customerFactor, "installations.create", map[string]string{"space_id": customer.spaceID, "application_id": app.ID, "scope": "space"})
	f.request(f.principalURL, http.MethodPost, installPath, customer.token, jsonType, "", install, http.StatusNotFound)
	f.step(f.opsURL, f.operatorToken, f.operatorSecret, "ops.applications.approve", map[string]any{"application_id": app.ID, "manifest_permissions": manifest})
	post(f.opsURL, "/ops/v1/applications/"+app.ID+"/approve", f.operatorToken, map[string]any{"manifest_permissions": manifest})
	installed := publicProcessData[application.Installation](t, post(f.principalURL, installPath, customer.token, install))
	if installed.ID == "" || installed.ApplicationID != app.ID || installed.SpaceID != customer.spaceID || !slices.Contains(installed.ApprovedPermissions, approve) {
		t.Fatal("customer did not install the reviewed public application")
	}
	restrictions := []application.KeyRestriction{{SpaceID: customer.spaceID}}
	keyBody := map[string]any{"name": "Customer invoices", "grants": serverScopes, "restrict_to": restrictions, "allow_subject_assertion": true, "expires_at": time.Now().UTC().Add(time.Hour).Truncate(time.Second)}
	proof = maps.Clone(keyBody)
	proof["application_id"] = app.ID
	f.step(f.principalURL, publisher.token, publisherFactor, "applications.keys.create", proof)
	key := publicProcessData[struct {
		Key    application.ManagedKey `json:"key"`
		Secret string                 `json:"secret"`
	}](t, post(f.principalURL, "/v1/applications/"+app.ID+"/api-keys", publisher.token, keyBody))
	if key.Secret == "" || key.Key.ApplicationID != app.ID || !key.Key.AllowSubjectAssertion || !slices.Equal(key.Key.RestrictTo, restrictions) {
		t.Fatal("publisher did not obtain its customer-restricted server key")
	}
	groups := "/v1/spaces/" + customer.spaceID + "/groups"
	rootGroup := publicProcessData[authorization.Group](t, post(f.principalURL, groups, customer.token, map[string]string{"name": "Projects"}))
	project := publicProcessData[authorization.Group](t, post(f.principalURL, groups, customer.token, map[string]string{"name": "Invoice project", "parent_group_id": rootGroup.ID}))
	if rootGroup.ID == "" || rootGroup.SpaceID != customer.spaceID || project.ID == "" || project.SpaceID != customer.spaceID {
		t.Fatal("customer project is missing")
	}

	code, verifier, consentSecrets := consentPublicInvoiceOAuth(t, f, customer, app.ClientID, consentScopes, "req_invoice_initial_consent")
	token := func(form url.Values, headers ...http.Header) oauth2.Token {
		t.Helper()
		r := f.request(f.peerURL, http.MethodPost, "/oauth/token", "", "application/x-www-form-urlencoded", "", form, http.StatusOK, headers...)
		var out oauth2.Token
		if json.Unmarshal(r.body, &out) != nil || out.AccessToken == "" {
			t.Fatal("OAuth grant returned no access token")
		}
		return out
	}
	parent := token(url.Values{"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "redirect_uri": {invoiceApprovalCallback}, "resource": {app.ClientID}, "code": {code}, "code_verifier": {verifier}})
	if parent.RefreshToken == "" {
		t.Fatal("customer OAuth consent did not issue a refresh token")
	}
	governance := token(url.Values{"grant_type": {"refresh_token"}, "client_id": {app.ClientID}, "refresh_token": {parent.RefreshToken}, "resource": {"default"}, "scope": {delegate + " " + read}})
	introspect := func(raw string) server.IntrospectIdentity {
		t.Helper()
		return publicProcessData[server.IntrospectIdentity](t, post(f.peerServerURL, "/server/v1/tokens/introspect", key.Secret, map[string]string{"token": raw}))
	}
	root := introspect(parent.AccessToken)
	if !root.Active || root.MemberID == "" || root.MemberType != "agent" || root.SpaceID != customer.spaceID || len(root.OwnerChain) != 1 || root.OwnerChain[0].MemberID != customer.memberID {
		t.Fatal("OAuth parent does not belong to the consenting customer member")
	}
	child := publicProcessData[struct {
		Agent agent.Agent `json:"agent"`
		Key   string      `json:"agent_key"`
	}](t, post(f.principalURL, "/v1/me/agents", governance.AccessToken, map[string]any{"name": "Invoice reader", "source": "delegation", "expires_at": time.Now().UTC().Add(time.Hour)}))
	if child.Key == "" || child.Agent.OwnerMemberID != root.MemberID || child.Agent.SpaceID != customer.spaceID {
		t.Fatal("delegated reader does not belong to the OAuth parent")
	}
	delegation := map[string]any{"permissions": []string{read}, "scope": "group_tree", "anchor_group_id": project.ID}
	grantsPath := "/v1/me/agents/" + child.Agent.ID + "/grants"
	f.request(f.principalURL, http.MethodPut, grantsPath, governance.AccessToken, jsonType, "", delegation, http.StatusOK)
	delegated := token(url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {parent.AccessToken}, "actor_token": {child.Key}, "resource": {app.ClientID}, "scope": {read}},
		http.Header{"X-Request-Id": {invoiceDelegationRequest}})
	reader := introspect(delegated.AccessToken)
	if !reader.Active || reader.MemberID != child.Agent.ID || len(reader.OwnerChain) != 2 || reader.OwnerChain[0].MemberID != root.MemberID || reader.OwnerChain[1].MemberID != customer.memberID {
		t.Fatal("exchanged child token does not identify the expected owner chain")
	}
	return oauthInvoiceApprovalSetup{
		customer: customer, publisher: publisher, customerFactor: customerFactor, appID: app.ID, clientID: app.ClientID, serverKey: key.Secret, projectID: project.ID,
		rootGroupID: rootGroup.ID, parentID: root.MemberID, parentToken: parent.AccessToken, childID: child.Agent.ID, childToken: delegated.AccessToken, childKey: child.Key,
		secrets: append(consentSecrets, publisher.token, publisher.refresh, publisher.password, publisherFactor, customer.token, customer.refresh, customer.password, customerFactor, f.operatorToken, f.operatorSecret,
			key.Secret, parent.AccessToken, parent.RefreshToken, governance.AccessToken, governance.RefreshToken, child.Key, delegated.AccessToken),
	}
}
