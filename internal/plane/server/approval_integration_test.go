package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/approval"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/stepup"
)

func TestBusinessApprovalHTTPCreateAndCheckConsumption(t *testing.T) {
	ctx := context.Background()
	st, authz, owner, spaceID, key, sessions := newServerFixture(t)
	if _, err := st.Pool.Exec(ctx, `UPDATE api_keys SET scopes = '["auth.authz:check", "auth.authz:explain"]'::jsonb`); err != nil {
		t.Fatal(err)
	}
	agents := &agent.Service{Store: st}
	created, _, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: owner.ID, CreatedByUser: "usr_server_actor", Name: "approval-server-agent", ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO authorization_grants (id, space_id, permission_keys, grantee_member_id, scope, anchor_space_id, granted_by)
		VALUES ('grt_server_approval', $1, '["auth.bindings:manage"]'::jsonb, $2, 'space', $1, $3)
	`, spaceID, created.ID, owner.ID); err != nil {
		t.Fatal(err)
	}
	approvals := &approval.Service{Store: st, Authorization: authz, StepUp: sessions}
	api := &API{Applications: &application.Service{Store: st, HMACKeys: [][]byte{[]byte(strings.Repeat("s", 32))}}, Authorization: authz, Sessions: sessions, Agents: agents, Approvals: approvals}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("server approval test", "1.0.0")))
	handler := route.Middleware(route.Server, mux)
	request := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	checkBody := fmt.Sprintf(`{"subject":{"member_id":%q},"action":"auth.bindings:manage","resource":{"type":"invoice","id":"inv_http_1","space_id":%q}}`, created.ID, spaceID)
	explain := func(wantDecision, wantCode string) {
		t.Helper()
		result := request("/server/v1/authz/explain", checkBody)
		if result.Code != http.StatusOK {
			t.Fatalf("explain status = %d", result.Code)
		}
		var out struct {
			Data ExplainDecision `json:"data"`
		}
		if err := json.Unmarshal(result.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Data.Decision != wantDecision || out.Data.DenyCode != wantCode || len(out.Data.Trace) == 0 {
			t.Fatalf("approval explain = %+v, want %s/%s", out.Data, wantDecision, wantCode)
		}
		last := out.Data.Trace[len(out.Data.Trace)-1]
		wantResult := "fail"
		if wantDecision == "allow" {
			wantResult = "pass"
		}
		if last.Step != "approval" || last.Result != wantResult || wantCode != "" && !strings.Contains(out.Data.Summary, wantCode) {
			t.Fatalf("approval trace and summary disagree: %+v", out.Data)
		}
	}
	explain("deny", "APPROVAL_REQUIRED")
	before := request("/server/v1/authz/check", checkBody)
	if before.Code != http.StatusOK || !strings.Contains(before.Body.String(), "APPROVAL_REQUIRED") {
		t.Fatalf("unapproved HTTP check = %d %s", before.Code, before.Body.String())
	}
	digest := sha256.Sum256([]byte("invoice HTTP request"))
	createBody := strings.TrimSuffix(checkBody, "}") + fmt.Sprintf(`,"request_digest":%q,"reason":"Approve invoice"}`, hex.EncodeToString(digest[:]))
	createdResponse := request("/server/v1/approvals", createBody)
	if createdResponse.Code != http.StatusOK {
		t.Fatalf("approval create HTTP status = %d, body = %s", createdResponse.Code, createdResponse.Body.String())
	}
	var response struct {
		Data approval.Request `json:"data"`
	}
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(response.Data.ID, "apr_") || response.Data.Status != "pending" {
		t.Fatalf("approval response = %+v", response.Data)
	}
	pending := request("/server/v1/authz/check", checkBody)
	if pending.Code != http.StatusOK || !strings.Contains(pending.Body.String(), "APPROVAL_PENDING") {
		t.Fatalf("pending HTTP check = %d %s", pending.Code, pending.Body.String())
	}
	explain("deny", "APPROVAL_PENDING")
	tokens, err := sessions.CreateForMember(ctx, "usr_server_actor", owner.ID, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	proofDigest, err := stepup.DigestValue(map[string]any{"approval_id": response.Data.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		UPDATE sessions SET step_up_operation = 'approvals.approve', step_up_digest = $2,
		    step_up_method = 'totp', step_up_expires_at = now() + interval '5 minutes'
		WHERE id = $1
	`, tokens.SessionID, proofDigest); err != nil {
		t.Fatal(err)
	}
	proof := session.WithStepUpRequirement(ctx, session.StepUpRequirement{SessionID: tokens.SessionID, Operation: "approvals.approve", Digest: proofDigest})
	if _, err := approvals.Decide(proof, "usr_server_actor", response.Data.ID, true); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		explain("allow", "")
	}
	previewBody := strings.TrimSuffix(checkBody, "}") + `,"changes":[{"operation":"set_space_envelope","included":false}]}`
	simulation := request("/server/v1/authz/simulate", previewBody)
	var preview SimulateOutput
	if simulation.Code != http.StatusOK || json.Unmarshal(simulation.Body.Bytes(), &preview.Body) != nil ||
		preview.Body.Data.Before.Decision != "allow" || preview.Body.Data.After.DenyCode != "ENVELOPE_EXCLUDED" {
		t.Fatalf("approved action preview failed with HTTP %d", simulation.Code)
	}
	var consumed bool
	if err := st.Pool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM approval_requests WHERE id = $1`, response.Data.ID).Scan(&consumed); err != nil || consumed {
		t.Fatalf("explanation or simulation consumed a business approval: consumed=%v error=%v", consumed, err)
	}
	keyedRequest := httptest.NewRequest(http.MethodPost, "/server/v1/authz/check", strings.NewReader(checkBody))
	keyedRequest.Header.Set("Authorization", "Bearer "+key)
	keyedRequest.Header.Set("Content-Type", "application/json")
	keyedRequest.Header.Set("Idempotency-Key", "approval-check")
	keyedResponse := httptest.NewRecorder()
	handler.ServeHTTP(keyedResponse, keyedRequest)
	if keyedResponse.Code != http.StatusBadRequest || !strings.Contains(keyedResponse.Body.String(), "VALIDATION_FAILED") {
		t.Fatal("approval check did not reject a replay key")
	}
	explain("allow", "")
	invalidItem := fmt.Sprintf(`{"subject":{},"action":"auth.bindings:manage","resource":{"type":"invoice","id":"inv_http_2","space_id":%q}}`, spaceID)
	failedBatch := request("/server/v1/authz/batch-check", `{"requests":[`+checkBody+`,`+invalidItem+`]}`)
	if failedBatch.Code != http.StatusBadRequest {
		t.Fatalf("invalid batch status = %d", failedBatch.Code)
	}
	explain("allow", "")
	var consumedAudits int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'approval.consume' AND resource_id = $1`, response.Data.ID).Scan(&consumedAudits); err != nil || consumedAudits != 0 {
		t.Fatalf("failed batch left %d approval consumption audits (error %v)", consumedAudits, err)
	}
	if _, err := st.Pool.Exec(ctx, `
		CREATE FUNCTION fail_batch_decision_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.resource_id = 'inv_batch_audit_failure' AND NEW.decision_id IS NOT NULL THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END;
		$$;
		CREATE TRIGGER fail_batch_decision_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION fail_batch_decision_audit();
	`); err != nil {
		t.Fatal(err)
	}
	deniedItem := fmt.Sprintf(`{"subject":{"member_id":%q},"action":"missing:read","resource":{"type":"invoice","id":"inv_batch_audit_failure","space_id":%q}}`, created.ID, spaceID)
	failedBatch = request("/server/v1/authz/batch-check", `{"requests":[`+checkBody+`,`+deniedItem+`]}`)
	if failedBatch.Code != http.StatusServiceUnavailable || !strings.Contains(failedBatch.Body.String(), "UNAVAILABLE") {
		t.Fatal("batch audit failure did not return unavailable")
	}
	explain("allow", "")
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'approval.consume' AND resource_id = $1`, response.Data.ID).Scan(&consumedAudits); err != nil || consumedAudits != 0 {
		t.Fatalf("audit failure left %d approval consumption audits (error %v)", consumedAudits, err)
	}
	allowed := request("/server/v1/authz/check", checkBody)
	if allowed.Code != http.StatusOK || !strings.Contains(allowed.Body.String(), `"decision":"allow"`) {
		t.Fatalf("approved HTTP check = %d %s", allowed.Code, allowed.Body.String())
	}
	replayed := request("/server/v1/authz/check", checkBody)
	if replayed.Code != http.StatusOK || !strings.Contains(replayed.Body.String(), "APPROVAL_REQUIRED") {
		t.Fatalf("replayed HTTP check = %d %s", replayed.Code, replayed.Body.String())
	}
	explain("deny", "APPROVAL_REQUIRED")

	concurrentBody := fmt.Sprintf(`{"subject":{"member_id":%q},"action":"auth.bindings:manage","resource":{"type":"invoice","id":"inv_http_concurrent","space_id":%q}}`, created.ID, spaceID)
	concurrentCreate := strings.TrimSuffix(concurrentBody, "}") + fmt.Sprintf(`,"request_digest":%q}`, hex.EncodeToString(digest[:]))
	createdResponse = request("/server/v1/approvals", concurrentCreate)
	if createdResponse.Code != http.StatusOK || json.Unmarshal(createdResponse.Body.Bytes(), &response) != nil || response.Data.ID == "" {
		t.Fatal("concurrent batch approval could not be created")
	}
	proofDigest, err = stepup.DigestValue(map[string]any{"approval_id": response.Data.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		UPDATE sessions SET step_up_operation = 'approvals.approve', step_up_digest = $2,
		    step_up_method = 'totp', step_up_expires_at = now() + interval '5 minutes'
		WHERE id = $1
	`, tokens.SessionID, proofDigest); err != nil {
		t.Fatal(err)
	}
	proof = session.WithStepUpRequirement(ctx, session.StepUpRequirement{SessionID: tokens.SessionID, Operation: "approvals.approve", Digest: proofDigest})
	if _, err := approvals.Decide(proof, "usr_server_actor", response.Data.ID, true); err != nil {
		t.Fatal(err)
	}
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			results <- request("/server/v1/authz/batch-check", `{"requests":[`+concurrentBody+`]}`)
		}()
	}
	allowedCount := 0
	for range 2 {
		result := <-results
		var batch struct {
			Data []CheckDecision `json:"data"`
		}
		if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &batch) != nil || len(batch.Data) != 1 {
			t.Fatalf("concurrent batch returned status %d", result.Code)
		}
		switch {
		case batch.Data[0].Decision == "allow":
			allowedCount++
		case batch.Data[0].Decision == "deny" && batch.Data[0].DenyCode == "APPROVAL_REQUIRED":
		default:
			t.Fatalf("unexpected concurrent batch decision %+v", batch.Data[0])
		}
	}
	if allowedCount != 1 {
		t.Fatalf("concurrent batches consumed one approval %d times", allowedCount)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'approval.consume' AND resource_id = $1`, response.Data.ID).Scan(&consumedAudits); err != nil || consumedAudits != 1 {
		t.Fatalf("concurrent batches left %d approval consumption audits (error %v)", consumedAudits, err)
	}

	expiringBody := fmt.Sprintf(`{"subject":{"member_id":%q},"action":"auth.bindings:manage","resource":{"type":"invoice","id":"inv_http_expiring","space_id":%q}}`, created.ID, spaceID)
	expiringCreate := strings.TrimSuffix(expiringBody, "}") + fmt.Sprintf(`,"request_digest":%q}`, hex.EncodeToString(digest[:]))
	createdResponse = request("/server/v1/approvals", expiringCreate)
	if createdResponse.Code != http.StatusOK || json.Unmarshal(createdResponse.Body.Bytes(), &response) != nil || response.Data.ID == "" {
		t.Fatal("expiring batch approval could not be created")
	}
	proofDigest, err = stepup.DigestValue(map[string]any{"approval_id": response.Data.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		UPDATE sessions SET step_up_operation = 'approvals.approve', step_up_digest = $2,
		    step_up_method = 'totp', step_up_expires_at = now() + interval '5 minutes'
		WHERE id = $1
	`, tokens.SessionID, proofDigest); err != nil {
		t.Fatal(err)
	}
	proof = session.WithStepUpRequirement(ctx, session.StepUpRequirement{SessionID: tokens.SessionID, Operation: "approvals.approve", Digest: proofDigest})
	if _, err := approvals.Decide(proof, "usr_server_actor", response.Data.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE approval_requests SET approved_expires_at = clock_timestamp() + interval '8 seconds' WHERE id = $1`, response.Data.ID); err != nil {
		t.Fatal(err)
	}
	lockReady := make(chan struct{})
	lockRelease := make(chan struct{})
	lockDone := make(chan error, 1)
	lockReleased := false
	defer func() {
		if !lockReleased {
			close(lockRelease)
			<-lockDone
		}
	}()
	go func() {
		lockDone <- st.InTx(ctx, func(q *db.Queries) error {
			if _, err := q.LockApprovalRequest(ctx, db.LockApprovalRequestParams{ID: response.Data.ID}); err != nil {
				return err
			}
			close(lockReady)
			<-lockRelease
			return nil
		})
	}()
	select {
	case <-lockReady:
	case err := <-lockDone:
		lockReleased = true
		t.Fatalf("lock approval fixture: %v", err)
	}
	expiryResults := make(chan *httptest.ResponseRecorder, 2)
	go func() { expiryResults <- request("/server/v1/authz/explain", expiringBody) }()
	go func() { expiryResults <- request("/server/v1/authz/batch-check", `{"requests":[`+expiringBody+`]}`) }()
	waitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for {
		var waiting int
		if err := st.Pool.QueryRow(waitCtx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%FindApprovedApprovalRequest%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 2 {
			break
		}
		select {
		case <-waitCtx.Done():
			t.Fatal("approval checks did not wait on the fixture lock")
		case <-time.After(20 * time.Millisecond):
		}
	}
	for {
		var expired bool
		if err := st.Pool.QueryRow(waitCtx, `SELECT approved_expires_at <= clock_timestamp() FROM approval_requests WHERE id = $1`, response.Data.ID).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			break
		}
		select {
		case <-waitCtx.Done():
			t.Fatal("approval did not expire while checks waited")
		case <-time.After(20 * time.Millisecond):
		}
	}
	close(lockRelease)
	err = <-lockDone
	lockReleased = true
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		result := <-expiryResults
		if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"decision":"deny"`) || !strings.Contains(result.Body.String(), "APPROVAL_REQUIRED") {
			t.Fatalf("expired approval after lock wait returned %d: %s", result.Code, result.Body.String())
		}
	}
}
