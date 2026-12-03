package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/plystra/auth/examples/invoice-saas"
	"github.com/plystra/auth/internal/approval"
	"github.com/plystra/auth/internal/audit"
	"github.com/plystra/auth/internal/plane/server"
	"github.com/testcontainers/testcontainers-go"
)

func TestPublicOAuthInvoiceApprovalAcrossProcesses(t *testing.T) {
	const issuer = "https://invoice-auth.example.test"
	f := startPublicAuthProcess(t, issuer)
	s := setupPublicInvoiceApproval(t, f)
	const jsonType = "application/json"
	const invoiceID = "inv_public_approval"
	const invoicePath = "/invoices/" + invoiceID
	const successRequest = "req_saas_approved_invoice"
	businessDB, err := f.harness.CloneEmpty(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = businessDB.Close(context.Background()) })
	cli := buildInvoiceCLI(t, businessDB.URL)
	cli.run(t, "migrate")
	cli.run(t, "seed", "--id", invoiceID, "--space-id", s.customer.spaceID, "--group-id", s.projectID, "--amount-cents", "12345", "--currency", "USD")
	// Testcontainers may return localhost. The example requires a literal loopback IP for HTTP.
	jwks := strings.Replace(f.peerURL, "http://localhost:", "http://127.0.0.1:", 1) + "/.well-known/jwks.json"
	serverURL := strings.Replace(f.serverURL, "http://localhost:", "http://127.0.0.1:", 1)
	business := cli.serve(t, issuer, jwks, serverURL, s.clientID, s.serverKey)

	checked := func(r publicProcessResponse) publicProcessResponse {
		t.Helper()
		for _, secret := range s.secrets {
			if secret != "" && bytes.Contains(r.body, []byte(secret)) {
				t.Fatal("a public invoice, decision or audit response exposed a credential")
			}
		}
		return r
	}
	read := func(token string) invoicesaas.Invoice {
		t.Helper()
		result := checked(f.request(business, http.MethodGet, invoicePath, token, "", "", nil, http.StatusOK))
		i := publicProcessData[invoicesaas.Invoice](t, result)
		if result.decisionID == "" || i.ID != invoiceID || i.SpaceID != s.customer.spaceID || i.GroupID != s.projectID || i.AmountCents != 12345 || i.Currency != "USD" {
			t.Fatal("authorized read did not return the seeded customer invoice")
		}
		return i
	}
	approve := func(token, requestID string, status int) publicProcessResponse {
		t.Helper()
		return checked(f.request(business, http.MethodPost, invoicePath+"/approve", token, jsonType, "", map[string]int{"expected_version": 1}, status, http.Header{"X-Request-Id": {requestID}}))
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
	child := rejection(approve(s.childToken, "req_saas_readonly_child", http.StatusForbidden), "TOKEN_SCOPE_EXCLUDED")
	if child.Details.DecisionID == "" || child.Details.ApprovalID != "" {
		t.Fatal("a read-only child must receive a denial without an approval")
	}
	pending := rejection(approve(s.parentToken, "req_saas_request_approval", http.StatusForbidden), "APPROVAL_REQUIRED")
	sum := sha256.Sum256([]byte(`{"action":"invoice:approve","invoice_id":"inv_public_approval","version":1,"amount_cents":12345,"currency":"USD"}`))
	digest := hex.EncodeToString(sum[:])
	if pending.Details.DecisionID == "" || pending.Details.ApprovalID == "" || pending.Details.Digest != digest {
		t.Fatal("parent request omitted the approval or digest of the exact draft")
	}
	if i := read(s.childToken); i.Status != "draft" || i.Version != 1 || i.ApprovedBy != "" || i.ApprovedAt != nil {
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
		failedApproval := approve(s.parentToken, outageApproval, http.StatusServiceUnavailable)
		for _, failed := range []publicProcessResponse{failedRead, failedApproval} {
			details := rejection(failed, "UNAVAILABLE").Details
			if failed.decisionID != "" || details.DecisionID != "" || details.ApprovalID != "" || bytes.Contains(failed.body, []byte(invoiceID)) {
				t.Fatal("failed authorization returned an invoice, decision or approval")
			}
		}
	}()
	if draft := read(s.childToken); draft.Status != "draft" || draft.Version != 1 || draft.ApprovedAt != nil || draft.ApprovedBy != "" {
		t.Fatal("the invoice changed while the Auth decision service was unavailable")
	}
	auditStatus := func() []invoicesaas.AuditDeliveryStatus {
		t.Helper()
		output, err := cli.command(t, "audit-status").Output()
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
	decide := func(token string, status int) publicProcessResponse {
		t.Helper()
		return checked(f.request(f.peerURL, http.MethodPost, "/v1/approvals/"+item.ID+"/approve", token, jsonType, "", nil, status))
	}
	rejection(decide(s.publisher.token, http.StatusForbidden), "PERMISSION_DENIED")
	rejection(decide(s.customer.token, http.StatusForbidden), "STEP_UP_REQUIRED")
	f.step(f.principalURL, s.customer.token, s.customerFactor, "approvals.approve", map[string]string{"approval_id": item.ID})
	if a := publicProcessData[approval.Request](t, decide(s.customer.token, http.StatusOK)); a.ID != item.ID || a.Status != "approved" {
		t.Fatal("customer step-up did not approve the same request")
	}

	success := approve(s.parentToken, successRequest, http.StatusOK)
	approved := publicProcessData[invoicesaas.Invoice](t, success)
	if success.decisionID == "" || approved.Status != "approved" || approved.Version != 2 || approved.ApprovedBy != s.parentID || approved.ApprovedAt == nil {
		t.Fatal("parent retry did not persist one approved invoice version")
	}
	replayed := rejection(approve(s.parentToken, "req_saas_replay_approval", http.StatusForbidden), "APPROVAL_REQUIRED")
	if replayed.Details.DecisionID == "" || replayed.Details.ApprovalID != "" {
		t.Fatal("replay of the stale draft created another approval")
	}
	events := func(filters url.Values) []audit.Event {
		t.Helper()
		return publicProcessData[[]audit.Event](t, checked(f.request(f.principalURL, http.MethodGet, "/v1/spaces/"+s.customer.spaceID+"/audit-logs?"+filters.Encode(), s.customer.token, "", "", nil, http.StatusOK)))
	}
	agents := []struct {
		token, member, deny string
		owners              []string
	}{
		{s.parentToken, s.parentID, "NO_MATCHING_PERMISSION", []string{s.customer.memberID}},
		{s.childToken, s.childID, "OWNER_ENVELOPE_EXCLUDED", []string{s.parentID, s.customer.memberID}},
	}
	for _, a := range agents {
		if saved := read(a.token); saved.Status != approved.Status || saved.Version != approved.Version ||
			saved.ApprovedBy != s.parentID || saved.ApprovedAt == nil || !saved.ApprovedAt.Equal(*approved.ApprovedAt) {
			t.Fatal("the original Agent token could not read the one approved version after replay")
		}
	}
	const reducedRequest = "req_saas_reduce_consent"
	_, _, moreSecrets := consentPublicInvoiceOAuth(t, f, s.customer, s.clientID, []string{"auth.agents:create"}, reducedRequest)
	s.secrets = append(s.secrets, moreSecrets...)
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
	denyAudit := func(action, id, permission, member, code string, owners []string) audit.Event {
		t.Helper()
		list := events(url.Values{"action": {action}, "decision_id": {id}})
		if id == "" || len(list) != 1 {
			t.Fatalf("expected one %s audit for the denied operation, got %d", action, len(list))
		}
		e := list[0]
		if e.DecisionID != id || e.MemberID != member || e.ResourceID != invoiceID || e.ResourceGroupID != s.projectID ||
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
	denyAudit("authz.check", child.Details.DecisionID, "invoice:approve", s.childID, child.Code, agents[1].owners)
	denyAudit("authz.check", pending.Details.DecisionID, "invoice:approve", s.parentID, pending.Code, agents[0].owners)
	resource := map[string]string{"type": "invoice", "id": invoiceID, "space_id": s.customer.spaceID, "group_id": s.projectID}
	for _, a := range agents {
		denied := rejection(checked(f.request(business, http.MethodGet, invoicePath, a.token, "", "", nil, http.StatusForbidden)), a.deny)
		businessDenial := denyAudit("authz.check", denied.Details.DecisionID, "invoice:read", a.member, a.deny, a.owners)
		for _, node := range []string{f.serverURL, f.peerServerURL} {
			body := map[string]any{"subject": map[string]string{"token": a.token}, "action": "invoice:read", "resource": resource}
			d := publicProcessData[server.ExplainDecision](t, checked(f.request(node, http.MethodPost, "/server/v1/authz/explain", s.serverKey, jsonType, "", body, http.StatusOK)))
			if d.Decision != "deny" || d.DenyCode != a.deny || d.Summary == "" || len(d.Trace) == 0 || d.PolicyVersion != strconv.FormatInt(businessDenial.PolicyVersion, 10) {
				t.Fatal("an Auth node's explanation disagreed with the SaaS read denial")
			}
			denyAudit("authz.explain", d.DecisionID, "invoice:read", a.member, a.deny, a.owners)
		}
	}
	// A subsequent stale approval request cannot change the invoice. Its
	// business audit digest identifies the persisted version even after read access was withdrawn.
	const staleRequest = "req_saas_stale_draft_after_reduction"
	stale := rejection(approve(s.parentToken, staleRequest, http.StatusForbidden), "NO_MATCHING_PERMISSION")
	if stale.Details.DecisionID == "" || stale.Details.ApprovalID != "" {
		t.Fatal("a stale draft retry after consent reduction created another approval")
	}
	for _, action := range []string{"approval.create", "approval.approved", "approval.consume"} {
		list := events(url.Values{"action": {action}, "member_id": {s.parentID}})
		if len(list) != 1 {
			t.Fatalf("expected one %s audit, got %d", action, len(list))
		}
		e := list[0]
		var m map[string]any
		if json.Unmarshal(e.Metadata, &m) != nil || m["requested_resource_id"] != invoiceID || m["request_digest"] != digest || e.ResourceID != item.ID || e.ResourceType != "approval" ||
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
	// The outbox is asynchronous. A confirmed CLI receipt must identify the
	// same central business event, distinct from Auth's permission decision.
	deadline := time.Now().Add(20 * time.Second)
	for {
		var receipt, staleReceipt string
		matches := 0
		for _, delivery := range auditStatus() {
			if delivery.RequestID == staleRequest && delivery.State == "delivered" && delivery.Action == "invoice.approve" && delivery.Outcome == "deny" {
				staleReceipt = delivery.AuditID
			}
			if delivery.InvoiceID == invoiceID && delivery.Action == "invoice.approve" && delivery.Outcome == "success" {
				matches++
				if delivery.RequestID != successRequest || matches != 1 {
					t.Fatal("successful approval was reported more than once or lost its request ID")
				}
				if delivery.State == "delivered" {
					receipt = delivery.AuditID
				}
			}
		}
		if receipt != "" && staleReceipt != "" {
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
			current := events(url.Values{"action": {"invoice.approve"}, "request_id": {staleRequest}})
			versionTwo := sha256.Sum256([]byte(`{"action":"invoice:approve","invoice_id":"inv_public_approval","version":2,"amount_cents":12345,"currency":"USD"}`))
			var staleMeta map[string]any
			if len(current) != 1 || current[0].ID != staleReceipt || current[0].Outcome != "deny" || current[0].ResourceID != invoiceID ||
				current[0].MemberID != s.parentID || json.Unmarshal(current[0].Metadata, &staleMeta) != nil || staleMeta["request_digest"] != hex.EncodeToString(versionTwo[:]) {
				t.Fatal("post-revocation audit did not identify the persisted second invoice version")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("business outbox did not confirm the approved and stale retries")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
