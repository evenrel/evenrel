package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evenrel/evenrel/examples/invoice-saas"
	"github.com/evenrel/evenrel/internal/approval"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
)

func TestPublicOAuthInvoiceApprovalAcrossProcesses(t *testing.T) {
	const issuer = "https://invoice-auth.example.test"
	f := startPublicAuthProcess(t, issuer)
	s := setupPublicInvoiceApproval(t, f)
	const jsonType = "application/json"
	const invoiceID = "inv_public_approval"
	const invoicePath = "/invoices/" + invoiceID
	const rejectedInvoiceID = "inv_customer_declined"
	const revokedInvoiceID = "inv_approval_revoked_before_use"
	const successRequest = "req_saas_approved_invoice"
	const failedConsumeRequest = "req_saas_approval_consumption_audit_failure"
	businessDB, err := f.harness.CloneEmpty(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = businessDB.Close(context.Background()) })
	cli := buildInvoiceCLI(t, businessDB.URL)
	cli.run(t, "migrate")
	cli.run(t, "seed", "--id", invoiceID, "--space-id", s.customer.spaceID, "--group-id", s.projectID, "--amount-cents", "12345", "--currency", "USD")
	cli.run(t, "seed", "--id", rejectedInvoiceID, "--space-id", s.customer.spaceID, "--group-id", s.projectID, "--amount-cents", "12345", "--currency", "USD")
	cli.run(t, "seed", "--id", revokedInvoiceID, "--space-id", s.customer.spaceID, "--group-id", s.projectID, "--amount-cents", "12345", "--currency", "USD")
	cli.run(t, "seed", "--id", "inv_other", "--space-id", s.customer.spaceID, "--group-id", s.rootGroupID, "--amount-cents", "12345", "--currency", "USD")
	// Testcontainers may return localhost. The example requires a literal loopback IP for HTTP.
	jwks := strings.Replace(f.peerURL, "http://localhost:", "http://127.0.0.1:", 1) + "/.well-known/jwks.json"
	serverURL := strings.Replace(f.serverURL, "http://localhost:", "http://127.0.0.1:", 1)
	target, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal("parse isolated Auth server URL")
	}
	forward := &httputil.ReverseProxy{Rewrite: func(req *httputil.ProxyRequest) { req.SetURL(target) }}
	var auditUnavailable atomic.Bool
	auditProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/server/v1/audit/events" && r.Header.Get("X-Request-Id") == successRequest && auditUnavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(auditProxy.Close)
	business, stopBusiness := cli.serve(t, issuer, jwks, auditProxy.URL, s.clientID, s.serverKey)
	auditOrigin := strings.Replace(f.peerURL, "http://localhost:", "http://127.0.0.1:", 1)
	invoiceReadCLI(t, business, auditOrigin, s.customer.spaceID, invoiceID, s.childToken, s.customer.token)("")
	verifyHTTPAndSDKDenials(t, f, s, issuer, serverURL, auditOrigin)

	checked := func(r publicProcessResponse) publicProcessResponse {
		t.Helper()
		for _, secret := range s.secrets {
			if secret != "" && bytes.Contains(r.body, []byte(secret)) {
				t.Fatal("a public invoice, decision or audit response exposed a credential")
			}
		}
		return r
	}
	events := func(filters url.Values) []audit.Event {
		t.Helper()
		return publicProcessData[[]audit.Event](t, checked(f.request(f.principalURL, http.MethodGet, "/v1/spaces/"+s.customer.spaceID+"/audit-logs?"+filters.Encode(), s.customer.token, "", "", nil, http.StatusOK)))
	}
	read := func(id, token string) invoicesaas.Invoice {
		t.Helper()
		result := checked(f.request(business, http.MethodGet, "/invoices/"+id, token, "", "", nil, http.StatusOK))
		i := publicProcessData[invoicesaas.Invoice](t, result)
		if result.decisionID == "" || i.ID != id || i.SpaceID != s.customer.spaceID || i.GroupID != s.projectID || i.AmountCents != 12345 || i.Currency != "USD" {
			t.Fatal("authorized read did not return the seeded customer invoice")
		}
		return i
	}
	approve := func(id, token, requestID string, status int) publicProcessResponse {
		t.Helper()
		return checked(f.request(business, http.MethodPost, "/invoices/"+id+"/approve", token, jsonType, "", map[string]int{"expected_version": 1}, status, http.Header{"X-Request-Id": {requestID}}))
	}
	type failure struct {
		Code    string
		Details struct {
			DecisionID string `json:"decision_id"`
			ApprovalID string `json:"approval_id"`
			Digest     string `json:"request_digest"`
		}
	}
	rejection := func(r publicProcessResponse, code string) failure {
		t.Helper()
		var envelope struct{ Error failure }
		if json.Unmarshal(r.body, &envelope) != nil || envelope.Error.Code != code {
			t.Fatalf("expected rejection %s, got %s", code, envelope.Error.Code)
		}
		return envelope.Error
	}
	child := rejection(approve(invoiceID, s.childToken, "req_saas_readonly_child", http.StatusForbidden), "TOKEN_SCOPE_EXCLUDED")
	if child.Details.DecisionID == "" || child.Details.ApprovalID != "" {
		t.Fatal("a read-only child must receive a denial without an approval")
	}
	pending := rejection(approve(invoiceID, s.parentToken, "req_saas_request_approval", http.StatusForbidden), "APPROVAL_REQUIRED")
	sum := sha256.Sum256([]byte(`{"action":"invoice:approve","invoice_id":"inv_public_approval","version":1,"amount_cents":12345,"currency":"USD"}`))
	digest := hex.EncodeToString(sum[:])
	if pending.Details.DecisionID == "" || pending.Details.ApprovalID == "" || pending.Details.Digest != digest {
		t.Fatal("parent request omitted the approval or digest of the exact draft")
	}
	if i := read(invoiceID, s.childToken); i.Status != "draft" || i.Version != 1 || i.ApprovedBy != "" || i.ApprovedAt != nil {
		t.Fatal("a denied or pending approval mutated the invoice")
	}
	const outageRead = "req_invoice_read_during_outage"
	const outageApproval = "req_invoice_approve_during_outage"
	func() {
		docker, err := testcontainers.NewDockerClientWithOpts(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = docker.Close() }()
		id := f.primary.GetContainerID()
		if _, err := docker.ContainerPause(t.Context(), id, client.ContainerPauseOptions{}); err != nil {
			t.Fatal("pause the isolated Auth decision service", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if _, err := docker.ContainerUnpause(ctx, id, client.ContainerUnpauseOptions{}); err != nil {
				t.Fatal("resume the isolated Auth decision service", err)
			}
		}()
		failedRead := checked(f.request(business, http.MethodGet, invoicePath, s.childToken, "", "", nil, http.StatusServiceUnavailable, http.Header{"X-Request-Id": {outageRead}}))
		failedApproval := approve(invoiceID, s.parentToken, outageApproval, http.StatusServiceUnavailable)
		for _, failed := range []publicProcessResponse{failedRead, failedApproval} {
			details := rejection(failed, "UNAVAILABLE").Details
			if failed.decisionID != "" || details.DecisionID != "" || details.ApprovalID != "" || bytes.Contains(failed.body, []byte(invoiceID)) {
				t.Fatal("failed authorization returned an invoice, decision or approval")
			}
		}
	}()
	if draft := read(invoiceID, s.childToken); draft.Status != "draft" || draft.Version != 1 || draft.ApprovedAt != nil || draft.ApprovedBy != "" {
		t.Fatal("the invoice changed while the Auth decision service was unavailable")
	}
	auditStatus := func(args ...string) []invoicesaas.AuditDeliveryStatus {
		t.Helper()
		output, err := cli.command(t, append([]string{"audit-status"}, args...)...).Output()
		if err != nil {
			t.Fatal("reading the business audit outbox failed")
		}
		return publicProcessData[[]invoicesaas.AuditDeliveryStatus](t, checked(publicProcessResponse{body: output}))
	}
	failures := map[string]string{outageRead: "invoice.read", outageApproval: "invoice.approve"}
	for _, record := range auditStatus() {
		if action, found := failures[record.RequestID]; found && record.Action == action && record.InvoiceID == invoiceID && record.Outcome == "failure" {
			delete(failures, record.RequestID)
		}
	}
	if len(failures) != 0 {
		t.Fatal("the business audit omitted a failed operation during the Auth outage")
	}

	inbox := func(token string) []approval.InboxRequest {
		t.Helper()
		return publicProcessData[[]approval.InboxRequest](t, checked(f.request(f.peerURL, http.MethodGet, "/v1/approvals", token, "", "", nil, http.StatusOK)))
	}
	if len(inbox(s.publisher.token)) != 0 {
		t.Fatal("publisher could see customer approvals")
	}
	items := inbox(s.customer.token)
	if len(items) != 1 {
		t.Fatalf("customer inbox contained %d requests", len(items))
	}
	item := items[0]
	if item.ID != pending.Details.ApprovalID || item.Status != "pending" || item.RequestDigest != digest || item.AgentMemberID != s.parentID || item.Action != "invoice:approve" ||
		item.Resource.ID != invoiceID || item.Resource.GroupID != s.projectID || item.Resource.SpaceID != s.customer.spaceID || !strings.Contains(item.Reason, "12345 minor units USD, version 1") ||
		len(item.DelegationChain) != 2 || item.DelegationChain[0].ID != s.parentID || item.DelegationChain[0].Source != "oauth" || item.DelegationChain[0].OAuthClientID != s.clientID || item.DelegationChain[1].ID != s.customer.memberID {
		t.Fatal("customer inbox lost the draft, application or owner chain")
	}
	decide := func(approvalID, token string, status int) publicProcessResponse {
		t.Helper()
		return checked(f.request(f.peerURL, http.MethodPost, "/v1/approvals/"+approvalID+"/approve", token, jsonType, "", nil, status))
	}
	rejection(decide(item.ID, s.publisher.token, http.StatusForbidden), "PERMISSION_DENIED")
	rejection(decide(item.ID, s.customer.token, http.StatusForbidden), "STEP_UP_REQUIRED")
	f.step(f.principalURL, s.customer.token, s.customerFactor, "approvals.approve", map[string]string{"approval_id": item.ID})
	if a := publicProcessData[approval.Request](t, decide(item.ID, s.customer.token, http.StatusOK)); a.ID != item.ID || a.Status != "approved" {
		t.Fatal("customer step-up did not approve the same request")
	}

	// Only approval-consumption audit inserts fail in this disposable Auth
	// database. All approval state and invoice data is exercised through HTTP.
	func() {
		fault, err := pgx.Connect(t.Context(), f.database.OwnerURL)
		if err != nil {
			t.Fatal("could not connect to the disposable database to inject the audit failure")
		}
		defer func() { _ = fault.Close(context.Background()) }()
		if _, err := fault.Exec(t.Context(), `CREATE FUNCTION test_reject_invoice_consume_audit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION '%', TG_NAME; END $$;
			CREATE TRIGGER test_reject_invoice_consume_audit BEFORE INSERT ON audit_logs
			FOR EACH ROW WHEN (NEW.action='approval.consume') EXECUTE FUNCTION test_reject_invoice_consume_audit()`); err != nil {
			t.Fatal("could not enable the disposable approval-consumption audit failure")
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := fault.Exec(ctx, `ALTER TABLE audit_logs DISABLE TRIGGER test_reject_invoice_consume_audit`); err != nil {
				t.Fatal("could not restore the disposable approval-consumption audit sink")
			}
		}()
		failed := approve(invoiceID, s.parentToken, failedConsumeRequest, http.StatusServiceUnavailable)
		details := rejection(failed, "UNAVAILABLE").Details
		if failed.decisionID != "" || details.DecisionID != "" || details.ApprovalID != "" ||
			bytes.Contains(failed.body, []byte("test_reject_invoice_consume_audit")) || bytes.Contains(failed.body, []byte(invoiceID)) {
			t.Fatal("the failed consumption returned a decision, approval, draft or database detail")
		}
		if draft := read(invoiceID, s.childToken); draft.Status != "draft" || draft.Version != 1 || draft.ApprovedAt != nil || draft.ApprovedBy != "" {
			t.Fatal("a failed approval-consumption audit mutated the invoice")
		}
		resource := server.CheckResource{Type: "invoice", ID: invoiceID, SpaceID: s.customer.spaceID, GroupID: s.projectID}
		check := server.CheckBody{Subject: server.CheckSubject{Token: s.parentToken}, Action: "invoice:approve", Resource: resource}
		explained := publicProcessData[server.ExplainDecision](t, checked(f.request(f.peerServerURL, http.MethodPost, "/server/v1/authz/explain", s.serverKey, jsonType, "", check, http.StatusOK)))
		if explained.Decision != "allow" || explained.DecisionID == "" || explained.DenyCode != "" {
			t.Fatal("the other Auth process could not find the original usable approval")
		}
		if len(events(url.Values{"action": {"approval.consume"}, "member_id": {s.parentID}})) != 0 {
			t.Fatal("the failed approval attempt left a consumption audit")
		}
	}()

	auditUnavailable.Store(true)
	success := approve(invoiceID, s.parentToken, successRequest, http.StatusOK)
	approved := publicProcessData[invoicesaas.Invoice](t, success)
	if success.decisionID == "" || approved.Status != "approved" || approved.Version != 2 || approved.ApprovedBy != s.parentID || approved.ApprovedAt == nil {
		t.Fatal("parent retry did not persist one approved invoice version")
	}
	var successDeliveryID string
	retryDeadline := time.Now().Add(15 * time.Second)
	for successDeliveryID == "" && time.Now().Before(retryDeadline) {
		deliveries := auditStatus("--request-id", successRequest)
		if len(deliveries) != 1 || deliveries[0].InvoiceID != invoiceID || deliveries[0].Action != "invoice.approve" ||
			deliveries[0].Outcome != "success" || deliveries[0].State != "pending" || deliveries[0].AuditID != "" {
			t.Fatal("the approved invoice did not have one unconfirmed business receipt")
		}
		reply := deliveries[0]
		if reply.LastError == "AUTH_REJECTED" && reply.NextAttemptAt != nil && reply.NextAttemptAt.After(time.Now().Add(5*time.Second)) {
			successDeliveryID = reply.ID
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if successDeliveryID == "" {
		t.Fatal("the approval receipt did not reach a durable scheduled retry")
	}
	if len(events(url.Values{"action": {"invoice.approve"}, "request_id": {successRequest}})) != 0 {
		t.Fatal("central audit has a receipt for a blocked delivery")
	}
	stopBusiness()
	auditUnavailable.Store(false)
	business, _ = cli.serve(t, issuer, jwks, auditProxy.URL, s.clientID, s.serverKey)
	replayed := rejection(approve(invoiceID, s.parentToken, "req_saas_replay_approval", http.StatusForbidden), "APPROVAL_REQUIRED")
	if replayed.Details.DecisionID == "" || replayed.Details.ApprovalID != "" {
		t.Fatal("replay of the stale draft created another approval")
	}
	agents := []struct {
		token, member, deny string
		owners              []string
	}{
		{s.parentToken, s.parentID, "NO_MATCHING_PERMISSION", []string{s.customer.memberID}},
		{s.childToken, s.childID, "OWNER_ENVELOPE_EXCLUDED", []string{s.parentID, s.customer.memberID}},
	}
	for _, a := range agents {
		if saved := read(invoiceID, a.token); saved.Status != approved.Status || saved.Version != approved.Version ||
			saved.ApprovedBy != s.parentID || saved.ApprovedAt == nil || !saved.ApprovedAt.Equal(*approved.ApprovedAt) {
			t.Fatal("the original Agent token could not read the one approved version after replay")
		}
	}
	denyAudit := func(action, id, invoice, permission, member, code string, owners []string) audit.Event {
		t.Helper()
		list := events(url.Values{"action": {action}, "decision_id": {id}})
		if id == "" || len(list) != 1 {
			t.Fatalf("expected one %s audit for the denied operation, got %d", action, len(list))
		}
		e := list[0]
		if e.DecisionID != id || e.MemberID != member || e.ResourceID != invoice || e.ResourceGroupID != s.projectID ||
			e.SpaceID != s.customer.spaceID || e.PermissionKey != permission || e.Outcome != "deny" || e.DenyCode != code || len(e.OwnerChain) != len(owners) {
			t.Fatal("denied invoice operation lost its resource, decision or owner chain")
		}
		for i, owner := range owners {
			if e.OwnerChain[i].MemberID != owner {
				t.Fatal("denial audit identified a different owner")
			}
		}
		return e
	}
	denyAudit("authz.check", child.Details.DecisionID, invoiceID, "invoice:approve", s.childID, child.Code, agents[1].owners)
	denyAudit("authz.check", pending.Details.DecisionID, invoiceID, "invoice:approve", s.parentID, pending.Code, agents[0].owners)

	const rejectRequest = "req_customer_declines_invoice"
	const rejectedRetry = "req_saas_retry_declined_invoice"
	pendingRejected := rejection(approve(rejectedInvoiceID, s.parentToken, "req_saas_request_declined_invoice", http.StatusForbidden), "APPROVAL_REQUIRED")
	rejectedID := pendingRejected.Details.ApprovalID
	sumRejected := sha256.Sum256([]byte(`{"action":"invoice:approve","invoice_id":"inv_customer_declined","version":1,"amount_cents":12345,"currency":"USD"}`))
	rejectedDigest := hex.EncodeToString(sumRejected[:])
	if rejectedID == "" || pendingRejected.Details.Digest != rejectedDigest {
		t.Fatal("the declined draft did not have its own approval and digest")
	}
	f.step(f.principalURL, s.customer.token, s.customerFactor, "approvals.reject", map[string]string{"approval_id": rejectedID})
	rejected := publicProcessData[approval.Request](t, checked(f.request(f.peerURL, http.MethodPost,
		"/v1/approvals/"+rejectedID+"/reject", s.customer.token, jsonType, "", nil, http.StatusOK, http.Header{"X-Request-Id": {rejectRequest}})))
	if rejected.ID != rejectedID || rejected.Status != "rejected" || rejected.RequestDigest != rejectedDigest {
		t.Fatal("customer rejection did not preserve the approval and draft digest")
	}
	attempt := rejection(approve(rejectedInvoiceID, s.parentToken, rejectedRetry, http.StatusForbidden), "APPROVAL_REJECTED")
	if attempt.Details.ApprovalID != "" || attempt.Details.Digest != "" || len(inbox(s.customer.token)) != 0 {
		t.Fatal("retrying the declined draft created another approval")
	}
	declined := denyAudit("authz.check", attempt.Details.DecisionID, rejectedInvoiceID, "invoice:approve", s.parentID, attempt.Code, agents[0].owners)
	if declined.RequestID != rejectedRetry || declined.ApplicationID != s.appID {
		t.Fatal("the declined retry lost its request or application")
	}
	draft := publicProcessData[invoicesaas.Invoice](t, checked(f.request(business, http.MethodGet, "/invoices/"+rejectedInvoiceID,
		s.childToken, "", "", nil, http.StatusOK, http.Header{"X-Request-Id": {rejectedRetry}})))
	if draft.Status != "draft" || draft.Version != 1 || draft.ApprovedAt != nil || draft.ApprovedBy != "" {
		t.Fatal("rejecting a customer approval changed the draft")
	}
	rejectAudit := events(url.Values{"action": {"approval.rejected"}, "request_id": {rejectRequest}})
	if len(rejectAudit) != 1 || rejectAudit[0].ResourceID != rejectedID || rejectAudit[0].UserID != s.customer.userID ||
		rejectAudit[0].MemberID != s.parentID || len(rejectAudit[0].OwnerChain) != 1 || rejectAudit[0].OwnerChain[0].MemberID != s.customer.memberID {
		t.Fatal("the rejection audit lost the approval, approver or owner chain")
	}

	// Leave a genuine customer approval outstanding while consent is reduced.
	const revokePermissionRequest = "req_saas_remove_approve_permission"
	const retryRevokedApproval = "req_saas_retry_unused_approval"
	pendingRevoked := rejection(approve(revokedInvoiceID, s.parentToken, "req_saas_second_approval", http.StatusForbidden), "APPROVAL_REQUIRED")
	revokedSum := sha256.Sum256([]byte(`{"action":"invoice:approve","invoice_id":"` + revokedInvoiceID + `","version":1,"amount_cents":12345,"currency":"USD"}`))
	revokedDigest := hex.EncodeToString(revokedSum[:])
	revokedID := pendingRevoked.Details.ApprovalID
	if revokedID == "" || revokedID == item.ID || pendingRevoked.Details.Digest != revokedDigest {
		t.Fatal("the second invoice did not request its own draft-bound approval")
	}
	f.step(f.principalURL, s.customer.token, s.customerFactor, "approvals.approve", map[string]string{"approval_id": revokedID})
	unused := publicProcessData[approval.Request](t, decide(revokedID, s.customer.token, http.StatusOK))
	if unused.ID != revokedID || unused.Status != "approved" || unused.Resource.ID != revokedInvoiceID || unused.RequestDigest != revokedDigest {
		t.Fatal("the customer did not approve the second draft")
	}
	approvalCheck := server.CheckBody{
		Subject: server.CheckSubject{Token: s.parentToken}, Action: "invoice:approve",
		Resource: server.CheckResource{Type: "invoice", ID: revokedInvoiceID, SpaceID: s.customer.spaceID, GroupID: s.projectID},
	}
	for _, node := range []string{f.serverURL, f.peerServerURL} {
		explained := publicProcessData[server.ExplainDecision](t, checked(f.request(node, http.MethodPost, "/server/v1/authz/explain", s.serverKey, jsonType, "", approvalCheck, http.StatusOK)))
		if explained.Decision != "allow" || explained.DecisionID == "" || explained.DenyCode != "" {
			t.Fatal("the unused approval was not authorized on both nodes before consent changed")
		}
	}
	_, _, removedSecrets := consentPublicInvoiceOAuth(t, f, s.customer, s.clientID, []string{"invoice:read", "auth.agents:create"}, revokePermissionRequest)
	s.secrets = append(s.secrets, removedSecrets...)
	consentChange := events(url.Values{"action": {"oauth.consent.approve"}, "request_id": {revokePermissionRequest}})
	if len(consentChange) != 1 || consentChange[0].ApplicationID != s.appID || consentChange[0].MemberID != s.parentID || consentChange[0].UserID != s.customer.userID ||
		len(consentChange[0].OwnerChain) != 1 || consentChange[0].OwnerChain[0].MemberID != s.customer.memberID {
		t.Fatal("withdrawal of approval authority was not audited for the original customer and Agent")
	}
	withdrawn := rejection(approve(revokedInvoiceID, s.parentToken, retryRevokedApproval, http.StatusForbidden), "NO_MATCHING_PERMISSION")
	if withdrawn.Details.ApprovalID != "" || withdrawn.Details.Digest != "" || !time.Now().Before(unused.ExpiresAt) {
		t.Fatal("revoked authority retried the approval request or the outstanding approval had already expired")
	}
	revokedDenial := denyAudit("authz.check", withdrawn.Details.DecisionID, revokedInvoiceID, "invoice:approve", s.parentID, withdrawn.Code, agents[0].owners)
	if revokedDenial.RequestID != retryRevokedApproval || revokedDenial.ApplicationID != s.appID {
		t.Fatal("the SaaS retry was not tied to its decision and application")
	}
	wantVersion := strconv.FormatInt(revokedDenial.PolicyVersion, 10)
	for _, node := range []string{f.serverURL, f.peerServerURL} {
		result := publicProcessData[server.CheckDecision](t, checked(f.request(node, http.MethodPost, "/server/v1/authz/check", s.serverKey, jsonType, "", approvalCheck, http.StatusOK)))
		explained := publicProcessData[server.ExplainDecision](t, checked(f.request(node, http.MethodPost, "/server/v1/authz/explain", s.serverKey, jsonType, "", approvalCheck, http.StatusOK)))
		if result.Decision != "deny" || explained.Decision != result.Decision || result.DenyCode != withdrawn.Code || explained.DenyCode != result.DenyCode ||
			result.PolicyVersion != wantVersion || explained.PolicyVersion != result.PolicyVersion || explained.Summary == "" || len(explained.Trace) == 0 {
			t.Fatal("an Auth node accepted the old approval or disagreed about the reason for denial")
		}
		denyAudit("authz.check", result.DecisionID, revokedInvoiceID, "invoice:approve", s.parentID, withdrawn.Code, agents[0].owners)
		denyAudit("authz.explain", explained.DecisionID, revokedInvoiceID, "invoice:approve", s.parentID, withdrawn.Code, agents[0].owners)
	}
	for _, a := range agents {
		if draft := read(revokedInvoiceID, a.token); draft.Status != "draft" || draft.Version != 1 || draft.ApprovedAt != nil || draft.ApprovedBy != "" {
			t.Fatal("retrying an old approval mutated the second draft")
		}
	}

	const reducedRequest = "req_saas_reduce_consent"
	// The same two Auth nodes must honor the customer's consent reduction
	// while the operator session store is offline on both of them.
	nodes := []struct{ serverURL, opsURL, requestID string }{
		{f.serverURL, f.peerOpsURL, "req_maintenance_primary"},
		{f.peerServerURL, f.opsURL, "req_maintenance_peer"},
	}
	maintenanceDenials := make(map[string]audit.Event)
	func() {
		restore := beginOperatorSessionMaintenance(t, f)
		defer restore()
		check := server.CheckBody{
			Subject: server.CheckSubject{Token: s.childToken}, Action: "invoice:read",
			Resource: server.CheckResource{Type: "invoice", ID: invoiceID, SpaceID: s.customer.spaceID, GroupID: s.projectID},
		}
		for _, node := range nodes {
			outage := checked(f.request(node.opsURL, http.MethodGet, "/ops/v1/audit-logs", f.operatorToken, "", "", nil, http.StatusServiceUnavailable))
			rejection(outage, "UNAVAILABLE")
			if bytes.Contains(outage.body, []byte("operator_sessions")) || bytes.Contains(outage.body, []byte(`"data"`)) {
				t.Fatal("operator maintenance exposed storage details or audit data")
			}
			allowed := publicProcessData[server.CheckDecision](t, checked(f.request(node.serverURL, http.MethodPost,
				"/server/v1/authz/check", s.serverKey, jsonType, "", check, http.StatusOK)))
			if allowed.Decision != "allow" || allowed.DenyCode != "" || allowed.DecisionID == "" || allowed.PolicyVersion == "" {
				t.Fatal("operator maintenance blocked an authorized invoice read")
			}
		}
		_, _, moreSecrets := consentPublicInvoiceOAuth(t, f, s.customer, s.clientID, []string{"auth.agents:create"}, reducedRequest)
		s.secrets = append(s.secrets, moreSecrets...)
		for _, node := range nodes {
			denied := publicProcessData[server.CheckDecision](t, checked(f.request(node.serverURL, http.MethodPost,
				"/server/v1/authz/check", s.serverKey, jsonType, "", check, http.StatusOK, http.Header{"X-Request-Id": {node.requestID}})))
			if denied.Decision != "deny" || denied.DenyCode != "OWNER_ENVELOPE_EXCLUDED" {
				t.Fatal("operator maintenance hid a customer's consent reduction")
			}
			event := denyAudit("authz.check", denied.DecisionID, invoiceID, "invoice:read", s.childID, denied.DenyCode, agents[1].owners)
			if event.RequestID != node.requestID || event.ApplicationID != s.appID || denied.PolicyVersion != strconv.FormatInt(event.PolicyVersion, 10) {
				t.Fatal("the customer's decision audit did not identify the check during maintenance")
			}
			maintenanceDenials[node.requestID] = event
		}
	}()
	for _, node := range nodes {
		recorded := publicProcessData[[]audit.Event](t, checked(f.request(node.opsURL, http.MethodGet,
			"/ops/v1/audit-logs?action=authz.check&request_id="+node.requestID, f.operatorToken, "", "", nil, http.StatusOK)))
		want := maintenanceDenials[node.requestID]
		if len(recorded) != 1 || recorded[0].ID != want.ID || recorded[0].DecisionID != want.DecisionID || recorded[0].DenyCode != want.DenyCode {
			t.Fatal("the recovered operator listener did not return the other node's denial exactly once")
		}
	}
	changed := events(url.Values{"action": {"oauth.consent.approve"}, "request_id": {reducedRequest}})
	if len(changed) != 1 || changed[0].MemberID != s.parentID || changed[0].ApplicationID != s.appID ||
		changed[0].UserID != s.customer.userID || len(changed[0].OwnerChain) != 1 || changed[0].OwnerChain[0].MemberID != s.customer.memberID {
		t.Fatal("reduced consent was not recorded for the original customer, parent and application")
	}
	exchangeFilter := url.Values{"action": {"agent.token.exchange"}, "request_id": {invoiceDelegationRequest}}
	exchanges := events(exchangeFilter)
	if len(exchanges) != 1 {
		t.Fatalf("customer audit returned %d events for the reader's token exchange", len(exchanges))
	}
	exchange := exchanges[0]
	var delegated struct{ Audience, Scope string }
	if exchange.RequestID != invoiceDelegationRequest || exchange.Outcome != "success" || exchange.CredentialType != "agent_token_exchange" ||
		exchange.SpaceID != s.customer.spaceID || exchange.ApplicationID != s.appID || exchange.ActorID != s.parentID || exchange.MemberID != s.childID ||
		len(exchange.OwnerChain) != 2 || exchange.OwnerChain[0].MemberID != s.parentID || exchange.OwnerChain[1].MemberID != s.customer.memberID ||
		json.Unmarshal(exchange.Metadata, &delegated) != nil || delegated.Audience != s.clientID || delegated.Scope != "invoice:read" {
		t.Fatal("delegation audit lost the original reader, customer, application or granted scope after consent reduction")
	}
	publisherAudit := f.request(f.peerURL, http.MethodGet, "/v1/spaces/"+s.publisher.spaceID+"/audit-logs?"+exchangeFilter.Encode(), s.publisher.token, "", "", nil, http.StatusOK)
	if len(publicProcessData[[]audit.Event](t, checked(publisherAudit))) != 0 {
		t.Fatal("publisher audit included the customer's delegated token exchange")
	}
	resource := map[string]string{"type": "invoice", "id": invoiceID, "space_id": s.customer.spaceID, "group_id": s.projectID}
	for _, a := range agents {
		denied := rejection(checked(f.request(business, http.MethodGet, invoicePath, a.token, "", "", nil, http.StatusForbidden)), a.deny)
		businessDenial := denyAudit("authz.check", denied.Details.DecisionID, invoiceID, "invoice:read", a.member, a.deny, a.owners)
		for _, node := range []string{f.serverURL, f.peerServerURL} {
			body := map[string]any{"subject": map[string]string{"token": a.token}, "action": "invoice:read", "resource": resource}
			d := publicProcessData[server.ExplainDecision](t, checked(f.request(node, http.MethodPost, "/server/v1/authz/explain", s.serverKey, jsonType, "", body, http.StatusOK)))
			if d.Decision != "deny" || d.DenyCode != a.deny || d.Summary == "" || len(d.Trace) == 0 || d.PolicyVersion != strconv.FormatInt(businessDenial.PolicyVersion, 10) {
				t.Fatal("an Auth node's explanation disagreed with the SaaS read denial")
			}
			denyAudit("authz.explain", d.DecisionID, invoiceID, "invoice:read", a.member, a.deny, a.owners)
		}
	}
	// A subsequent stale approval request cannot change the invoice. Its
	// business audit digest identifies the persisted version even after read access was withdrawn.
	const staleRequest = "req_saas_stale_draft_after_reduction"
	stale := rejection(approve(invoiceID, s.parentToken, staleRequest, http.StatusForbidden), "NO_MATCHING_PERMISSION")
	if stale.Details.DecisionID == "" || stale.Details.ApprovalID != "" {
		t.Fatal("a stale draft retry after consent reduction created another approval")
	}
	for _, action := range []string{"approval.create", "approval.approved", "approval.consume"} {
		expected := map[string]struct{ invoice, digest string }{item.ID: {invoiceID, digest}}
		if action != "approval.consume" {
			expected[revokedID] = struct{ invoice, digest string }{revokedInvoiceID, revokedDigest}
		}
		if action == "approval.create" {
			expected[rejectedID] = struct{ invoice, digest string }{rejectedInvoiceID, rejectedDigest}
		}
		list := events(url.Values{"action": {action}, "member_id": {s.parentID}})
		if len(list) != len(expected) {
			t.Fatalf("expected %d %s audits, got %d", len(expected), action, len(list))
		}
		for _, e := range list {
			want, found := expected[e.ResourceID]
			delete(expected, e.ResourceID)
			var m map[string]any
			if !found || json.Unmarshal(e.Metadata, &m) != nil || m["requested_resource_id"] != want.invoice || m["request_digest"] != want.digest || e.ResourceType != "approval" ||
				e.PermissionKey != "invoice:approve" || e.SpaceID != s.customer.spaceID || e.ResourceGroupID != s.projectID || e.MemberID != s.parentID || len(e.OwnerChain) != 1 || e.OwnerChain[0].MemberID != s.customer.memberID {
				t.Fatalf("%s audit lost approval, invoice or owner identity", action)
			}
			if action == "approval.approved" {
				if e.UserID != s.customer.userID || e.ActorID != e.UserID || e.Plane != "principal" || e.CredentialType != "user_access_token" {
					t.Fatal("approval lacked its authenticated customer approver")
				}
			} else if e.ApplicationID != s.appID || e.Plane != "server" || e.CredentialType != "application_api_key" {
				t.Fatalf("%s lacked the authenticated publisher application", action)
			}
			if action == "approval.consume" && e.RequestID != successRequest {
				t.Fatal("approval was consumed by a different request than the successful invoice retry")
			}
		}
	}
	// The outbox is asynchronous. A confirmed CLI receipt must identify the
	// same central business event, distinct from Auth's permission decision.
	deadline := time.Now().Add(20 * time.Second)
	for {
		declinedDeliveries := auditStatus("--request-id", rejectedRetry)
		var declinedReceipt string
		declinedDelivered := 0
		for _, delivery := range declinedDeliveries {
			if delivery.RequestID != rejectedRetry || delivery.InvoiceID != rejectedInvoiceID {
				t.Fatal("filtered business audit returned a different request or invoice")
			}
			if delivery.State == "delivered" {
				declinedDelivered++
				if delivery.Action == "invoice.approve" && delivery.Outcome == "deny" {
					declinedReceipt = delivery.AuditID
				}
			}
		}
		var receipt, staleReceipt, revokedReceipt, failedConsumeReceipt string
		matches := 0
		for _, delivery := range auditStatus() {
			if delivery.RequestID == staleRequest && delivery.State == "delivered" && delivery.Action == "invoice.approve" && delivery.Outcome == "deny" {
				staleReceipt = delivery.AuditID
			}
			if delivery.RequestID == retryRevokedApproval && delivery.State == "delivered" && delivery.Action == "invoice.approve" &&
				delivery.Outcome == "deny" && delivery.InvoiceID == revokedInvoiceID {
				revokedReceipt = delivery.AuditID
			}
			if delivery.RequestID == failedConsumeRequest && delivery.State == "delivered" && delivery.Action == "invoice.approve" &&
				delivery.Outcome == "failure" && delivery.InvoiceID == invoiceID {
				failedConsumeReceipt = delivery.AuditID
			}
			if delivery.InvoiceID == invoiceID && delivery.Action == "invoice.approve" && delivery.Outcome == "success" {
				matches++
				if delivery.ID != successDeliveryID || delivery.RequestID != successRequest || matches != 1 {
					t.Fatal("restart changed or duplicated the successful approval receipt")
				}
				if delivery.State == "delivered" {
					receipt = delivery.AuditID
				}
			}
		}
		if receipt != "" && staleReceipt != "" && revokedReceipt != "" && failedConsumeReceipt != "" &&
			declinedReceipt != "" && declinedDelivered == 2 {
			first := auditStatus("--request-id", rejectedRetry, "--limit", "1")
			if len(declinedDeliveries) != 2 || len(first) != 1 || first[0] != declinedDeliveries[0] {
				t.Fatal("filtered limit was not applied to the matching audit entries")
			}
			second := auditStatus("--request-id", rejectedRetry, "--limit", "1", "--after", first[0].ID)
			if len(second) != 1 || second[0] != declinedDeliveries[1] || len(auditStatus("--request-id", strings.ToUpper(rejectedRetry))) != 0 {
				t.Fatal("filtered pagination lost the exact request match")
			}
			declinedEvents := events(url.Values{"action": {"invoice.approve"}, "request_id": {rejectedRetry}})
			var declinedMeta map[string]any
			if len(declinedEvents) != 1 || declinedEvents[0].ID != declinedReceipt || declinedEvents[0].Outcome != "deny" ||
				declinedEvents[0].ResourceID != rejectedInvoiceID || declinedEvents[0].MemberID != s.parentID ||
				len(declinedEvents[0].OwnerChain) != 1 || declinedEvents[0].OwnerChain[0].MemberID != s.customer.memberID ||
				json.Unmarshal(declinedEvents[0].Metadata, &declinedMeta) != nil || declinedMeta["request_digest"] != rejectedDigest {
				t.Fatal("the filtered CLI receipt did not match the declined invoice in customer audit")
			}
			list := events(url.Values{"action": {"invoice.approve"}, "request_id": {successRequest}})
			if len(list) != 1 {
				t.Fatalf("central audit returned %d business events for the approved retry", len(list))
			}
			e := list[0]
			var m map[string]any
			if e.ID != receipt || e.Outcome != "success" || e.MemberID != s.parentID || e.ApplicationID != s.appID || e.ResourceID != invoiceID || e.ResourceGroupID != s.projectID || e.SpaceID != s.customer.spaceID ||
				e.DecisionID != "" || len(e.OwnerChain) != 1 || e.OwnerChain[0].MemberID != s.customer.memberID || json.Unmarshal(e.Metadata, &m) != nil ||
				m["event_source"] != "application_reported" || m["subject_source"] != "application_assertion" || m["request_digest"] != digest {
				t.Fatal("business receipt did not match the reported invoice, parent, customer or digest")
			}
			failures := events(url.Values{"action": {"invoice.approve"}, "request_id": {failedConsumeRequest}})
			if len(failures) != 1 {
				t.Fatalf("the failed approval consumption produced %d business audits, want one", len(failures))
			}
			failed := failures[0]
			var failedMeta map[string]any
			if failed.ID != failedConsumeReceipt || failed.Outcome != "failure" || failed.MemberID != s.parentID || failed.ApplicationID != s.appID ||
				failed.ResourceID != invoiceID || failed.ResourceGroupID != s.projectID || failed.SpaceID != s.customer.spaceID ||
				len(failed.OwnerChain) != 1 || failed.OwnerChain[0].MemberID != s.customer.memberID ||
				json.Unmarshal(failed.Metadata, &failedMeta) != nil || failedMeta["request_digest"] != digest {
				t.Fatal("the failed consumption lost its separate business audit, customer identity or approval digest")
			}
			current := events(url.Values{"action": {"invoice.approve"}, "request_id": {staleRequest}})
			versionTwo := sha256.Sum256([]byte(`{"action":"invoice:approve","invoice_id":"inv_public_approval","version":2,"amount_cents":12345,"currency":"USD"}`))
			var staleMeta map[string]any
			if len(current) != 1 || current[0].ID != staleReceipt || current[0].Outcome != "deny" || current[0].ResourceID != invoiceID ||
				current[0].MemberID != s.parentID || json.Unmarshal(current[0].Metadata, &staleMeta) != nil || staleMeta["request_digest"] != hex.EncodeToString(versionTwo[:]) {
				t.Fatal("post-revocation audit did not identify the persisted second invoice version")
			}
			refused := events(url.Values{"action": {"invoice.approve"}, "request_id": {retryRevokedApproval}})
			if len(refused) != 1 {
				t.Fatalf("the unused approval retry produced %d business audits, want one", len(refused))
			}
			retry := refused[0]
			var revokedMeta map[string]any
			if retry.ID != revokedReceipt || retry.RequestID != revokedDenial.RequestID || retry.Outcome != "deny" ||
				retry.ResourceID != revokedInvoiceID || retry.ResourceGroupID != s.projectID || retry.SpaceID != s.customer.spaceID ||
				retry.MemberID != s.parentID || retry.ApplicationID != s.appID || len(retry.OwnerChain) != 1 ||
				retry.OwnerChain[0].MemberID != s.customer.memberID || json.Unmarshal(retry.Metadata, &revokedMeta) != nil ||
				revokedMeta["request_digest"] != revokedDigest {
				t.Fatal("the unused approval retry lost its business receipt, decision correlation or original invoice digest")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("business outbox did not confirm the approved, denied and failed attempts")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Restore only the read grant so the original credentials and the same
	// parent-to-child exchange are usable immediately before stopping the tree.
	_, _, restoredSecrets := consentPublicInvoiceOAuth(t, f, s.customer, s.clientID, []string{"invoice:read", "auth.agents:create"}, "req_saas_restore_read_before_stop")
	s.secrets = append(s.secrets, restoredSecrets...)
	introspect := func(node, token string) publicProcessResponse {
		t.Helper()
		return checked(f.request(node, http.MethodPost, "/server/v1/tokens/introspect", s.serverKey, jsonType, "", map[string]string{"token": token}, http.StatusOK))
	}
	expiresAt := make(map[string]int64, len(agents)+1)
	for _, a := range agents {
		identity := publicProcessData[server.IntrospectIdentity](t, introspect(f.serverURL, a.token))
		if !identity.Active || identity.MemberID != a.member || identity.ExpiresAt <= time.Now().Unix() {
			t.Fatal("the original credential was not active before stopping the approval chain")
		}
		expiresAt[a.token] = identity.ExpiresAt
		if invoice := read(invoiceID, a.token); invoice.Status != "approved" || invoice.Version != 2 {
			t.Fatal("restored consent did not permit reading the original approved invoice")
		}
	}
	exchangeForm := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {s.parentToken},
		"actor_token": {s.childKey}, "resource": {s.clientID}, "scope": {"invoice:read"},
	}
	const formType = "application/x-www-form-urlencoded"
	issued := f.request(f.principalURL, http.MethodPost, "/oauth/token", "", formType, "", exchangeForm, http.StatusOK)
	var newChild struct {
		Token string `json:"access_token"`
	}
	if json.Unmarshal(issued.body, &newChild) != nil || newChild.Token == "" {
		t.Fatal("the original delegation could not exchange credentials immediately before stop")
	}
	s.secrets = append(s.secrets, newChild.Token)
	issuedIdentity := publicProcessData[server.IntrospectIdentity](t, introspect(f.serverURL, newChild.Token))
	if !issuedIdentity.Active || issuedIdentity.MemberID != s.childID || issuedIdentity.ExpiresAt <= time.Now().Unix() {
		t.Fatal("the pre-stop token exchange did not return an active credential for the original child")
	}
	expiresAt[newChild.Token] = issuedIdentity.ExpiresAt

	const stopRequest = "req_saas_stop_approved_invoice_agent"
	checked(f.request(f.peerURL, http.MethodPost, "/v1/me/agents/"+s.parentID+"/stop", s.customer.token, jsonType, "", nil, http.StatusOK,
		http.Header{"X-Request-Id": {stopRequest}}))
	for _, node := range []string{f.serverURL, f.peerServerURL} {
		for _, token := range []string{s.parentToken, s.childToken, newChild.Token} {
			fields := publicProcessData[map[string]json.RawMessage](t, introspect(node, token))
			if time.Now().Unix() >= expiresAt[token] {
				t.Fatal("a credential reached its natural expiry before stop was verified")
			}
			if len(fields) != 1 || string(fields["active"]) != "false" {
				t.Fatal("a stopped approval-chain credential remained active or disclosed its identity")
			}
		}
	}
	exchangeDenied := checked(f.request(f.principalURL, http.MethodPost, "/oauth/token", "", formType, "", exchangeForm, http.StatusBadRequest))
	var oauthError map[string]string
	if json.Unmarshal(exchangeDenied.body, &oauthError) != nil || len(oauthError) != 2 || oauthError["error"] != "invalid_grant" || oauthError["error_description"] == "" {
		t.Fatal("the original exchange was not rejected with invalid_grant after stop")
	}
	stopped := events(url.Values{"action": {"agent.stop"}, "request_id": {stopRequest}})
	if len(stopped) != 1 || stopped[0].Outcome != "success" || stopped[0].UserID != s.customer.userID || stopped[0].ActorID != s.customer.memberID ||
		stopped[0].MemberID != s.parentID || stopped[0].ResourceType != "member" || stopped[0].ResourceID != s.parentID ||
		stopped[0].SpaceID != s.customer.spaceID || len(stopped[0].OwnerChain) != 1 || stopped[0].OwnerChain[0].MemberID != s.customer.memberID {
		t.Fatal("stop audit did not identify the same customer, parent and owner as the approval and denial")
	}
	consumed := events(url.Values{"action": {"approval.consume"}, "request_id": {successRequest}})
	if len(consumed) != 1 || consumed[0].ResourceID != item.ID || consumed[0].ApplicationID != s.appID || consumed[0].MemberID != stopped[0].MemberID ||
		len(consumed[0].OwnerChain) != 1 || consumed[0].OwnerChain[0].MemberID != stopped[0].OwnerChain[0].MemberID {
		t.Fatal("stopping the Agent changed the original approval consumption audit or its owner chain")
	}

	// Traverse the same history across both processes after revocation. The
	// customer's installation must not give its publisher an audit download.
	exportPath := "/v1/spaces/" + s.customer.spaceID + "/audit-exports?"
	for _, action := range []string{"oauth.consent.approve", "agent.token.exchange", "approval.consume", "authz.explain", "agent.stop"} {
		filter := url.Values{"member_id": {s.parentID}, "action": {action}}
		want := events(filter)
		if len(want) == 0 || action == "authz.explain" && len(want) < 2 {
			t.Fatalf("customer audit is missing the %s history", action)
		}
		filter.Set("format", "jsonl")
		filter.Set("limit", "1")
		for i, original := range want {
			node := f.peerURL
			if i%2 != 0 {
				node = f.principalURL
			}
			page := checked(f.request(node, http.MethodGet, exportPath+filter.Encode(), s.customer.token, "", "", nil, http.StatusOK))
			var row audit.Event
			if json.Unmarshal(page.body, &row) != nil || row.ID != original.ID || row.SpaceID != s.customer.spaceID ||
				row.Action != action || row.MemberID != original.MemberID || !slices.Equal(row.OwnerChain, original.OwnerChain) ||
				row.DecisionID != original.DecisionID || row.DenyCode != original.DenyCode || row.PolicyVersion != original.PolicyVersion ||
				row.Outcome != original.Outcome || row.ResourceID != original.ResourceID || row.RequestID != original.RequestID {
				t.Fatalf("download lost the %s event or historical authority on page %d", action, i+1)
			}
			if (page.nextCursor != "") != (i+1 < len(want)) {
				t.Fatalf("incorrect cursor for %s page %d", action, i+1)
			}
			filter.Set("cursor", page.nextCursor)
		}
	}
	foreign := "format=jsonl&request_id=" + stopRequest
	checked(f.request(f.peerURL, http.MethodGet, exportPath+foreign, s.publisher.token, "", "", nil, http.StatusForbidden))
	empty := checked(f.request(f.principalURL, http.MethodGet, "/v1/spaces/"+s.publisher.spaceID+"/audit-exports?"+foreign, s.publisher.token, "", "", nil, http.StatusOK))
	if len(empty.body) != 0 || empty.nextCursor != "" {
		t.Fatal("publisher download contained the customer's stop event or cursor")
	}
	opsDownload := checked(f.request(f.peerOpsURL, http.MethodGet, "/ops/v1/audit-exports?format=csv&action=agent.stop&request_id="+stopRequest,
		f.operatorToken, "", "", nil, http.StatusOK, http.Header{"X-Request-Id": {"req_invoice_stop_export"}}))
	records, err := csv.NewReader(bytes.NewReader(opsDownload.body)).ReadAll()
	if err != nil || len(records) != 2 || opsDownload.nextCursor != "" {
		t.Fatal("operator did not download the single matching stop event")
	}
	for field, value := range map[string]string{"id": stopped[0].ID, "space_id": s.customer.spaceID, "member_id": s.parentID, "request_id": stopRequest} {
		column := slices.Index(records[0], field)
		if column < 0 || records[1][column] != value {
			t.Fatalf("operator download differs from the customer audit in %s", field)
		}
	}
	logs := checked(f.request(f.opsURL, http.MethodGet, "/ops/v1/audit-logs?action=ops.audit.export&request_id=req_invoice_stop_export",
		f.operatorToken, "", "", nil, http.StatusOK))
	if exports := publicProcessData[[]audit.Event](t, logs); len(exports) != 1 || exports[0].Outcome != "success" ||
		bytes.Contains(logs.body, []byte(stopRequest)) {
		t.Fatal("the other Auth node did not observe a single export audit without request filters")
	}
}

func beginOperatorSessionMaintenance(t *testing.T, f *publicAuthProcess) func() {
	t.Helper()
	for _, base := range []string{f.opsURL, f.peerOpsURL} {
		f.request(base, http.MethodGet, "/ops/v1/audit-logs?limit=1", f.operatorToken, "", "", nil, http.StatusOK)
	}
	// Only the operator table's privileges in this disposable database
	// change. No HTTP response or authorization decision is intercepted.
	owner, err := pgx.Connect(t.Context(), f.database.OwnerURL)
	if err != nil {
		t.Fatal("connect to the isolated operator session store")
	}
	if _, err := owner.Exec(t.Context(), "REVOKE SELECT ON operator_sessions FROM evenrel_app"); err != nil {
		_ = owner.Close(context.Background())
		t.Fatal("isolate the operator session store")
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer func() { _ = owner.Close(ctx) }()
		if _, err := owner.Exec(ctx, "GRANT SELECT ON operator_sessions TO evenrel_app"); err != nil {
			t.Fatal("restore the operator session store")
		}
	}
}
