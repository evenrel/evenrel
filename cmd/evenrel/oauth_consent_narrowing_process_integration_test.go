package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/examples/invoice-saas"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/jackc/pgx/v5"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"golang.org/x/oauth2"
)

func TestOAuthConsentNarrowingAcrossAuthProcesses(t *testing.T) {
	t.Parallel()
	// The registered HTTPS issuer is the JWT identifier. The SaaS fetches keys
	// and calls the Auth API only at the fixture's explicit loopback addresses.
	const issuer = "https://invoice-auth.example.test"
	f := startPublicAuthProcess(t, issuer)
	const jsonType = "application/json"
	const read, manage, readSpace = "invoice:read", "auth.agents:create", "auth.members:read"
	const callback = "https://invoice.example.test/callback"
	permissions := []string{read, manage, readSpace}
	srvPermissions := []string{"auth.authz:check", "auth.authz:explain", "auth.tokens:introspect", "auth.audit:write"}
	permission := map[string]string{"key": read}
	f.step(f.opsURL, f.operatorToken, f.operatorSecret, "ops.permissions.create", permission)
	f.request(f.opsURL, http.MethodPost, "/ops/v1/permissions", f.operatorToken, jsonType, "", permission, http.StatusOK)
	admin := f.registerSpaceAdmin(t, "owner@example.test", "Invoice SaaS", "invoice-saas")
	space := "/v1/spaces/" + admin.spaceID
	post := func(path string, input any) publicProcessResponse {
		t.Helper()
		return f.request(f.principalURL, http.MethodPost, path, admin.token, jsonType, "", input, http.StatusOK)
	}
	post(space+"/grants", map[string]any{
		"grantee": map[string]string{"member_id": admin.memberID}, "scope": "space",
		"permissions": []string{read, manage, readSpace, "auth.applications:manage", "auth.authz:explain", "auth.tokens:introspect", "auth.audit:write"},
	})
	manifest := slices.Concat(permissions, srvPermissions)
	factor := admin.enrollTOTP()
	appBody := map[string]any{"name": "Invoice reader", "visibility": "private", "redirect_uris": []string{callback}, "manifest_permissions": manifest}
	f.step(f.principalURL, admin.token, factor, "applications.register", map[string]any{
		"space_id": admin.spaceID, "name": appBody["name"], "visibility": "private", "redirect_uris": appBody["redirect_uris"], "manifest_permissions": manifest,
	})
	app := publicProcessData[struct {
		ID       string `json:"id"`
		ClientID string `json:"client_id"`
	}](t, post(space+"/applications", appBody))
	f.step(f.principalURL, admin.token, factor, "installations.create", map[string]string{"space_id": admin.spaceID, "application_id": app.ID, "scope": "space"})
	post(space+"/installations", map[string]string{"application_id": app.ID})
	keyBody := map[string]any{"name": "Invoice checks", "grants": srvPermissions, "restrict_to": []map[string]any{{"space_id": admin.spaceID, "include_descendants": false}},
		"expires_at": time.Now().UTC().Add(time.Hour).Truncate(time.Second), "allow_subject_assertion": true,
	}
	keyBody["application_id"] = app.ID
	f.step(f.principalURL, admin.token, factor, "applications.keys.create", keyBody)
	delete(keyBody, "application_id")
	key := publicProcessData[struct {
		Secret string `json:"secret"`
	}](t, post("/v1/applications/"+app.ID+"/api-keys", keyBody)).Secret
	if app.ClientID == "" || key == "" {
		t.Fatal("missing public application or server key")
	}

	secrets := []string{key, admin.token}
	type consentRequest struct {
		handle, state, verifier string
	}
	beginConsent := func() consentRequest {
		t.Helper()
		state, nonce, verifier := f.random(), f.random(), oauth2.GenerateVerifier()
		query := url.Values{"response_type": {"code"}, "client_id": {app.ClientID}, "redirect_uri": {callback}, "resource": {app.ClientID},
			"scope": {strings.Join(permissions, " ")}, "state": {state}, "nonce": {nonce}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}}
		pending := f.request(f.peerURL, http.MethodGet, "/oauth/authorize?"+query.Encode(), admin.token, "", "", nil, http.StatusOK)
		var auth struct {
			ID string `json:"request_id"`
		}
		if json.Unmarshal(pending.body, &auth) != nil || !strings.HasPrefix(auth.ID, "ply_arq_") {
			t.Fatal("missing opaque consent request handle")
		}
		secrets = append(secrets, auth.ID, state, nonce, verifier)
		return consentRequest{auth.ID, state, verifier}
	}
	approve := func(node string, pending consentRequest, accepted []string, requestID string, status int) publicProcessResponse {
		t.Helper()
		return f.request(node, http.MethodPost, "/oauth/authorize", admin.token, jsonType, "", map[string]any{"request_id": pending.handle, "decision": "approve", "member_id": admin.memberID, "permissions": accepted}, status, http.Header{"X-Request-Id": {requestID}})
	}
	consentCode := func(pending consentRequest, confirmation publicProcessResponse) string {
		t.Helper()
		var redirect struct {
			To string `json:"redirect_to"`
		}
		if json.Unmarshal(confirmation.body, &redirect) != nil {
			t.Fatal("invalid consent response")
		}
		u, err := url.Parse(redirect.To)
		if err != nil || u.Query().Get("state") != pending.state || u.Query().Get("code") == "" || u.Scheme+"://"+u.Host+u.Path != callback {
			t.Fatal("invalid consent callback")
		}
		code := u.Query().Get("code")
		secrets = append(secrets, code)
		return code
	}
	consent := func(accepted []string, requestID string) (code, verifier string) {
		t.Helper()
		pending := beginConsent()
		return consentCode(pending, approve(f.principalURL, pending, accepted, requestID, http.StatusOK)), pending.verifier
	}
	type credentials struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	token := func(form url.Values) credentials {
		t.Helper()
		r := f.request(f.peerURL, http.MethodPost, "/oauth/token", "", "application/x-www-form-urlencoded", "", form, http.StatusOK)
		var result credentials
		if json.Unmarshal(r.body, &result) != nil || result.Access == "" {
			t.Fatal("missing OAuth access token")
		}
		return result
	}
	code, verifier := consent(permissions, "req_invoice_initial_consent")
	parent := token(url.Values{"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}, "resource": {app.ClientID}})
	governance := token(url.Values{"grant_type": {"refresh_token"}, "client_id": {app.ClientID}, "refresh_token": {parent.Refresh}, "scope": {strings.Join(permissions, " ")}, "resource": {"default"}})
	project := publicProcessData[struct {
		ID string `json:"id"`
	}](t, post(space+"/groups", map[string]string{"name": "Invoice project"}))
	const invoiceID = "inv_consent_narrowing"
	businessDB, err := f.harness.CloneEmpty(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = businessDB.Close(context.Background()) })
	cli := buildInvoiceCLI(t, businessDB.URL)
	cli.run(t, "migrate")
	cli.run(t, "seed", "--id", invoiceID, "--space-id", admin.spaceID, "--group-id", project.ID, "--amount-cents", "12345", "--currency", "USD")
	loopback := func(endpoint string) string {
		t.Helper()
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "http" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") || u.Port() == "" {
			t.Fatal("expected a loopback Auth endpoint")
		}
		return "http://127.0.0.1:" + u.Port()
	}
	business, _ := cli.serve(t, issuer, loopback(f.principalURL)+"/.well-known/jwks.json", loopback(f.peerServerURL), app.ClientID, key)
	child := publicProcessData[struct {
		Agent struct {
			ID string `json:"id"`
		} `json:"agent"`
		Key string `json:"agent_key"`
	}](t,
		f.request(f.principalURL, http.MethodPost, "/v1/me/agents", governance.Access, jsonType, "", map[string]any{"name": "Delegated invoice reader", "source": "delegation", "expires_at": time.Now().UTC().Add(time.Hour)}, http.StatusOK))
	f.request(f.principalURL, http.MethodPut, "/v1/me/agents/"+child.Agent.ID+"/grants", governance.Access, jsonType, "", map[string]any{"permissions": []string{read}, "scope": "group_tree", "anchor_group_id": project.ID}, http.StatusOK)
	delegated := token(url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {parent.Access}, "actor_token": {child.Key}, "resource": {app.ClientID}, "scope": {read}})
	introspect := func(node, credential string) publicProcessResponse {
		t.Helper()
		return f.request(node, http.MethodPost, "/server/v1/tokens/introspect", key, jsonType, "", map[string]string{"token": credential}, http.StatusOK)
	}
	identity := func(node, credential string) server.IntrospectIdentity {
		t.Helper()
		id := publicProcessData[server.IntrospectIdentity](t, introspect(node, credential))
		if !id.Active || id.MemberID == "" || id.ExpiresAt <= time.Now().Unix() {
			t.Fatal("expected an active, unexpired Agent identity")
		}
		return id
	}
	root := identity(f.peerServerURL, parent.Access).MemberID
	if identity(f.peerServerURL, delegated.Access).MemberID != child.Agent.ID {
		t.Fatal("unexpected exchanged identity")
	}
	secrets = append(secrets, parent.Access, parent.Refresh, governance.Access, governance.Refresh, delegated.Access, child.Key)
	checkPublic := func(body []byte) {
		t.Helper()
		for _, v := range secrets {
			if v != "" && bytes.Contains(body, []byte(v)) {
				t.Fatal("public decision or audit exposed a credential")
			}
		}
	}
	invoiceCheck := func(subject map[string]string) map[string]any {
		return map[string]any{"subject": subject, "action": read, "resource": map[string]string{
			"type": "invoice", "id": invoiceID, "space_id": admin.spaceID, "group_id": project.ID,
		}}
	}
	decision := func(base, operation string, subject map[string]string) server.ExplainDecision {
		t.Helper()
		r := f.request(base, http.MethodPost, "/server/v1/authz/"+operation, key, jsonType, "", invoiceCheck(subject), http.StatusOK)
		checkPublic(r.body)
		return publicProcessData[server.ExplainDecision](t, r)
	}
	agents := []struct {
		token, member, deny string
		owners              []string
	}{
		{parent.Access, root, "NO_MATCHING_PERMISSION", []string{admin.memberID}},
		{delegated.Access, child.Agent.ID, "OWNER_ENVELOPE_EXCLUDED", []string{root, admin.memberID}},
	}
	nodes := []string{f.serverURL, f.peerServerURL}
	checkLiveInvoiceAccess := func(parentToken, childToken string) []string {
		t.Helper()
		var versions []string
		for _, a := range []struct{ token, member string }{{parentToken, root}, {childToken, child.Agent.ID}} {
			for _, node := range nodes {
				d := decision(node, "check", map[string]string{"token": a.token})
				if identity(node, a.token).MemberID != a.member || d.Decision != "allow" || d.PolicyVersion == "" || d.DecisionID == "" {
					t.Fatal("the parent or child lost live invoice authority")
				}
				versions = append(versions, d.PolicyVersion)
			}
			r := f.request(business, http.MethodGet, "/invoices/"+invoiceID, a.token, "", "", nil, http.StatusOK)
			checkPublic(r.body)
			i := publicProcessData[invoicesaas.Invoice](t, r)
			if r.decisionID == "" || i.ID != invoiceID || i.SpaceID != admin.spaceID || i.GroupID != project.ID || i.AmountCents != 12345 || i.Currency != "USD" || i.Status != "draft" || i.Version != 1 {
				t.Fatal("OAuth Agent did not read the seeded invoice under a current Auth decision")
			}
		}
		return versions
	}
	events := func(node string, filters url.Values) []audit.Event {
		t.Helper()
		r := f.request(node, http.MethodGet, space+"/audit-logs?"+filters.Encode(), admin.token, "", "", nil, http.StatusOK)
		checkPublic(r.body)
		return publicProcessData[[]audit.Event](t, r)
	}
	event := func(filters url.Values) audit.Event {
		t.Helper()
		filters.Set("member_id", admin.memberID)
		rows := events(f.peerURL, filters)
		if len(rows) != 1 {
			t.Fatalf("public audit returned %d matching records", len(rows))
		}
		return rows[0]
	}
	checkGovernanceSpaceRead := func(wantStatus int) {
		t.Helper()
		for _, node := range []string{f.principalURL, f.peerURL} {
			response := f.request(node, http.MethodGet, space, governance.Access, "", "", nil, wantStatus)
			checkPublic(response.body)
			if wantStatus == http.StatusOK {
				result := publicProcessData[struct {
					ID string `json:"id"`
				}](t, response)
				if result.ID != admin.spaceID {
					t.Fatal("governance token did not read the expected Space")
				}
				continue
			}
			var result struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal(response.body, &result) != nil || result.Error.Code != "NO_MATCHING_PERMISSION" {
				t.Fatal("the original governance token did not lose its withdrawn Space permission")
			}
		}
	}
	beforeNarrowing := checkLiveInvoiceAccess(parent.Access, delegated.Access)
	// Space reads use the process-local decision cache. Repeat the same read
	// with the original token on both nodes before changing its consent.
	checkGovernanceSpaceRead(http.StatusOK)
	checkGovernanceSpaceRead(http.StatusOK)
	const narrowingID = "req_invoice_reduced_consent"
	pending := beginConsent()
	narrow := func(node string, status int) publicProcessResponse {
		t.Helper()
		return approve(node, pending, []string{manage}, narrowingID, status)
	}
	// Only audit inserts fail in the disposable database. Both nodes and the
	// independent SaaS keep using the original credentials during the fault.
	fault, err := pgx.Connect(t.Context(), f.database.OwnerURL)
	if err != nil {
		t.Fatal("could not connect to the disposable database to inject the audit failure")
	}
	t.Cleanup(func() { _ = fault.Close(context.Background()) })
	if _, err := fault.Exec(t.Context(), `CREATE FUNCTION test_reject_oauth_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION '%', TG_NAME; END $$;
		CREATE TRIGGER test_reject_oauth_consent_audit BEFORE INSERT ON audit_logs
		FOR EACH ROW WHEN (NEW.action='oauth.consent.approve') EXECUTE FUNCTION test_reject_oauth_audit()`); err != nil {
		t.Fatal("could not enable the disposable consent audit failure")
	}
	checkConsentError := func(r publicProcessResponse, expected string) {
		t.Helper()
		checkPublic(r.body)
		var body struct {
			Error    struct{ Code string } `json:"error"`
			Redirect json.RawMessage       `json:"redirect_to"`
			Code     json.RawMessage       `json:"code"`
		}
		if json.Unmarshal(r.body, &body) != nil || body.Error.Code != expected || body.Redirect != nil || body.Code != nil || bytes.Contains(r.body, []byte("test_reject_oauth_consent_audit")) {
			t.Fatal("consent did not return the expected public error without a code or callback")
		}
	}
	checkConsentError(narrow(f.principalURL, http.StatusServiceUnavailable), "temporarily_unavailable")
	checkGovernanceSpaceRead(http.StatusOK)
	if !slices.Equal(beforeNarrowing, checkLiveInvoiceAccess(parent.Access, delegated.Access)) {
		t.Fatal("a failed consent changed the parent or child authorization version")
	}
	for _, node := range []string{f.principalURL, f.peerURL} {
		if len(events(node, url.Values{"action": {"oauth.consent.approve"}, "request_id": {narrowingID}})) != 0 {
			t.Fatal("a failed consent recorded an approval audit")
		}
	}
	if _, err := fault.Exec(t.Context(), `ALTER TABLE audit_logs DISABLE TRIGGER test_reject_oauth_consent_audit`); err != nil {
		t.Fatal("could not restore the disposable consent audit sink")
	}
	consentCode(pending, narrow(f.peerURL, http.StatusOK))
	checkGovernanceSpaceRead(http.StatusForbidden)
	checkConsentError(narrow(f.principalURL, http.StatusBadRequest), "invalid_request")
	consented := event(url.Values{"action": {"oauth.consent.approve"}, "request_id": {narrowingID}})
	if consented.MemberID != root || consented.UserID != admin.userID || consented.ApplicationID != app.ID || len(consented.OwnerChain) != 1 || consented.OwnerChain[0].MemberID != admin.memberID {
		t.Fatal("narrowed consent did not retain the original Agent and owner")
	}
	for _, a := range agents {
		r := f.request(business, http.MethodGet, "/invoices/"+invoiceID, a.token, "", "", nil, http.StatusForbidden)
		checkPublic(r.body)
		var denied struct {
			Error struct {
				Code    string `json:"code"`
				Details struct {
					DecisionID string `json:"decision_id"`
				} `json:"details"`
			} `json:"error"`
		}
		if json.Unmarshal(r.body, &denied) != nil || denied.Error.Code != a.deny || denied.Error.Details.DecisionID == "" {
			t.Fatal("SaaS denial omitted the Auth decision or reason")
		}
		e := event(url.Values{"decision_id": {denied.Error.Details.DecisionID}, "action": {"authz.check"}})
		if e.DenyCode != a.deny || e.ResourceID != invoiceID || e.ResourceGroupID != project.ID || e.MemberID != a.member {
			t.Fatal("the SaaS decision did not resolve to the matching denied invoice read")
		}
	}
	for _, node := range nodes {
		for _, a := range agents {
			for _, op := range []string{"check", "explain"} {
				d := decision(node, op, map[string]string{"token": a.token})
				if d.Decision != "deny" || d.DenyCode != a.deny || d.DecisionID == "" || (op == "explain" && (d.Summary == "" || len(d.Trace) == 0)) {
					t.Fatalf("%s on old Agent token after narrower consent: decision=%s reason=%s", op, d.Decision, d.DenyCode)
				}
				e := event(url.Values{"action": {"authz." + op}, "decision_id": {d.DecisionID}})
				if e.MemberID != a.member || e.DecisionID != d.DecisionID || e.DenyCode != d.DenyCode || e.PermissionKey != read ||
					e.ResourceType != "invoice" || e.ResourceID != invoiceID || e.ResourceGroupID != project.ID || e.SpaceID != admin.spaceID ||
					e.Outcome != "deny" || len(e.OwnerChain) != len(a.owners) || strconv.FormatInt(e.PolicyVersion, 10) != d.PolicyVersion {
					t.Fatal("invoice denial lost the actor, resource or decision reference")
				}
				for i, owner := range a.owners {
					if e.OwnerChain[i].MemberID != owner {
						t.Fatal("invoice denial lost its owner chain")
					}
				}
			}
		}
		if decision(node, "check", map[string]string{"member_id": admin.memberID, "user_id": admin.userID}).Decision != "allow" {
			t.Fatal("narrowed app consent affected the owner's independent invoice grant")
		}
	}
	identity(f.peerServerURL, parent.Access)
	identity(f.peerServerURL, delegated.Access)
	retained := publicProcessData[struct {
		Agent struct {
			ID    string `json:"id"`
			Owner string `json:"owner_member_id"`
		} `json:"agent"`
	}](t,
		f.request(f.peerURL, http.MethodPost, "/v1/me/agents", governance.Access, jsonType, "", map[string]any{
			"name": "After consent was narrowed", "source": "delegation", "expires_at": time.Now().UTC().Add(time.Hour),
		}, http.StatusOK))
	if retained.Agent.ID == "" || retained.Agent.ID == child.Agent.ID || retained.Agent.Owner != root {
		t.Fatal("the original governance token could not create an independent child under its retained scope")
	}

	// Restore the read grant by explicit consent so the same exchange and
	// business operation are both demonstrably usable immediately before stop.
	restoreCode, restoreVerifier := consent(permissions, "req_invoice_restore_consent")
	restored := token(url.Values{"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "redirect_uri": {callback}, "code": {restoreCode}, "code_verifier": {restoreVerifier}, "resource": {app.ClientID}})
	fresh := token(url.Values{"grant_type": {"refresh_token"}, "client_id": {app.ClientID}, "refresh_token": {restored.Refresh}, "resource": {app.ClientID}, "scope": {read}})
	if fresh.Refresh == "" || fresh.Refresh == restored.Refresh {
		t.Fatal("refresh did not yield a new unspent credential")
	}
	exchange := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {fresh.Access}, "actor_token": {child.Key}, "resource": {app.ClientID}, "scope": {read}}
	freshChild := token(exchange)
	pendingCode, pendingVerifier := consent(permissions, "req_invoice_pending_consent")
	outsider := f.registerSpaceAdmin(t, "independent@example.test", "Independent customer", "independent-customer")
	secrets = append(secrets, restored.Access, restored.Refresh, fresh.Access, fresh.Refresh, freshChild.Access, outsider.token, outsider.refresh)
	stopPath := "/v1/me/agents/" + root + "/stop"
	f.request(f.peerURL, http.MethodPost, stopPath, outsider.token, jsonType, "", nil, http.StatusForbidden)
	beforeStop := checkLiveInvoiceAccess(fresh.Access, freshChild.Access)
	keys, err := jwk.Parse(f.request(f.principalURL, http.MethodGet, "/.well-known/jwks.json", "", "", "", nil, http.StatusOK).body)
	if err != nil {
		t.Fatal("could not read public signing keys before stopping the Agent")
	}
	const stopID = "req_invoice_owner_stops_root"
	stopHeaders := http.Header{"X-Request-Id": {stopID}}
	const faultName = "test_reject_oauth_stop_audit"
	if _, err := fault.Exec(t.Context(), `CREATE TRIGGER test_reject_oauth_stop_audit BEFORE INSERT ON audit_logs
		FOR EACH ROW WHEN (NEW.action='agent.stop') EXECUTE FUNCTION test_reject_oauth_audit()`); err != nil {
		t.Fatal("could not enable the disposable stop audit failure")
	}
	failed := f.request(f.principalURL, http.MethodPost, stopPath, admin.token, jsonType, "", nil, http.StatusServiceUnavailable, stopHeaders)
	checkPublic(failed.body)
	var problem struct {
		Error struct{ Code string } `json:"error"`
		Data  json.RawMessage       `json:"data"`
	}
	if json.Unmarshal(failed.body, &problem) != nil || problem.Error.Code != "UNAVAILABLE" || len(problem.Data) != 0 || bytes.Contains(failed.body, []byte(faultName)) {
		t.Fatal("a failed stop must return only a public service error")
	}
	for _, node := range []string{f.principalURL, f.peerURL} {
		if len(events(node, url.Values{"action": {"agent.stop"}, "request_id": {stopID}})) != 0 {
			t.Fatal("a failed stop recorded a success audit")
		}
	}
	if !slices.Equal(checkLiveInvoiceAccess(fresh.Access, freshChild.Access), beforeStop) {
		t.Fatal("a failed stop changed the parent or child authorization version")
	}
	renewed := token(url.Values{"grant_type": {"refresh_token"}, "client_id": {app.ClientID}, "refresh_token": {fresh.Refresh}, "resource": {app.ClientID}, "scope": {read}})
	exchanged := token(exchange)
	if renewed.Refresh == "" || renewed.Refresh == fresh.Refresh || identity(f.serverURL, renewed.Access).MemberID != root ||
		identity(f.serverURL, exchanged.Access).MemberID != child.Agent.ID {
		t.Fatal("a failed stop changed the authority to refresh or delegate")
	}
	secrets = append(secrets, renewed.Access, renewed.Refresh, exchanged.Access)
	if _, err := fault.Exec(t.Context(), `ALTER TABLE audit_logs DISABLE TRIGGER test_reject_oauth_stop_audit`); err != nil {
		t.Fatal("could not restore the disposable audit sink")
	}
	f.request(f.peerURL, http.MethodPost, stopPath, admin.token, jsonType, "", nil, http.StatusOK, stopHeaders)
	for _, node := range nodes {
		for _, credential := range []string{fresh.Access, freshChild.Access, parent.Access, delegated.Access, renewed.Access, exchanged.Access} {
			r := introspect(node, credential)
			checkPublic(r.body)
			fields := publicProcessData[map[string]json.RawMessage](t, r)
			if len(fields) != 1 || string(fields["active"]) != "false" {
				t.Fatal("stopped OAuth subtree retained an active or disclosed identity")
			}
		}
		for _, credential := range []string{fresh.Access, freshChild.Access} {
			r := f.request(node, http.MethodPost, "/server/v1/authz/check", key, jsonType, "", invoiceCheck(map[string]string{"token": credential}), http.StatusUnauthorized)
			checkPublic(r.body)
			var rejected struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal(r.body, &rejected) != nil || rejected.Error.Code != "UNAUTHENTICATED" {
				t.Fatal("online invoice check did not reject the stopped identity")
			}
		}
		if decision(node, "check", map[string]string{"member_id": admin.memberID, "user_id": admin.userID}).Decision != "allow" {
			t.Fatal("stopping the Agent subtree revoked its human owner's independent invoice grant")
		}
	}
	for _, node := range []string{f.principalURL, f.peerURL} {
		for _, form := range []url.Values{
			exchange,
			{"grant_type": {"refresh_token"}, "client_id": {app.ClientID}, "refresh_token": {renewed.Refresh}, "resource": {app.ClientID}, "scope": {read}},
			{"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "redirect_uri": {callback}, "code": {pendingCode}, "code_verifier": {pendingVerifier}, "resource": {app.ClientID}},
		} {
			r := f.request(node, http.MethodPost, "/oauth/token", "", "application/x-www-form-urlencoded", "", form, http.StatusBadRequest)
			checkPublic(r.body)
			var rejected map[string]string
			if json.Unmarshal(r.body, &rejected) != nil || len(rejected) != 2 || rejected["error"] != "invalid_grant" || rejected["error_description"] == "" {
				t.Fatalf("expected invalid_grant without credentials for %s after stop", form.Get("grant_type"))
			}
		}
		type membership struct {
			ID string `json:"id"`
		}
		members := publicProcessData[[]membership](t, f.request(node, http.MethodGet, "/v1/me/members", outsider.token, "", "", nil, http.StatusOK))
		if !slices.ContainsFunc(members, func(m membership) bool { return m.ID == outsider.memberID }) {
			t.Fatal("independent account lost its membership after another owner stopped an Agent")
		}
	}
	stopped := event(url.Values{"action": {"agent.stop"}, "request_id": {stopID}})
	if stopped.Outcome != "success" || stopped.ActorID != admin.memberID || stopped.UserID != admin.userID ||
		stopped.MemberID != root || stopped.ResourceType != "member" || stopped.ResourceID != root || stopped.SpaceID != admin.spaceID ||
		len(stopped.OwnerChain) != 1 || stopped.OwnerChain[0].MemberID != admin.memberID {
		t.Fatal("public stop audit did not identify the account, root Agent and complete owner chain")
	}
	for _, a := range []struct{ credential, member string }{{fresh.Access, root}, {freshChild.Access, child.Agent.ID}} {
		verify := func(at time.Time) (jwt.Token, error) {
			return jwt.ParseString(a.credential, jwt.WithKeySet(keys), jwt.WithIssuer(issuer), jwt.WithAudience(app.ClientID),
				jwt.WithSubject(a.member), jwt.WithRequiredClaim("exp"), jwt.WithClock(jwt.ClockFunc(func() time.Time { return at })))
		}
		claims, err := verify(time.Now())
		if err != nil {
			t.Fatal("offline verification rejected the stopped but unexpired signed token")
		}
		expiry, _ := claims.Expiration()
		if _, err := verify(expiry.Add(-time.Second)); err != nil {
			t.Fatal("offline verification rejected the token before its signed expiry")
		}
		if _, err := verify(expiry); !errors.Is(err, jwt.TokenExpiredError()) {
			t.Fatal("offline verification did not reject the token at its signed expiry")
		}
	}
}
