//go:build performance

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/jackc/pgx/v5"
)

func TestAuthzBatchRechecksNativeAgentExpiryBetweenItems(t *testing.T) {
	f := startPublicAuthProcess(t, "http://localhost")
	db, err := pgx.Connect(t.Context(), f.database.URL)
	if err != nil {
		t.Fatal("connect to disposable batch fixture database")
	}
	defer func() { _ = db.Close(context.Background()) }()

	// Let the first item reach its deny audit before waiting for the second
	// item's credential to expire. Product writes use the running Auth API.
	if _, err := db.Exec(t.Context(), `
		CREATE FUNCTION wait_for_batch_agent_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.action = 'authz.check' AND NEW.resource_id = 'batch-agent-expiry-first' THEN
				PERFORM pg_advisory_xact_lock(732511);
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER wait_for_batch_agent_expiry BEFORE INSERT ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION wait_for_batch_agent_expiry();
		SELECT pg_advisory_lock(732511);`); err != nil {
		t.Fatal("install expiry synchronization in disposable batch fixture")
	}
	spaceID, agentID, agentKey, applicationKey, expiry := createAuthzPerformanceFixture(t, f, 6*time.Second)
	first := server.CheckBody{
		Subject: server.CheckSubject{Token: agentKey},
		Action:  "benchmark:unknown",
		Resource: server.CheckResource{
			Type: "document", ID: "batch-agent-expiry-first", SpaceID: spaceID, OwnerMemberID: agentID,
		},
	}
	second := first
	second.Action = performanceAction
	second.Resource.ID = "batch-agent-expiry-second"

	initial := second
	initial.Resource.ID = "batch-agent-original-key"
	mismatch := second
	mismatch.Resource.ID = "batch-agent-mismatched-key"
	prefix, _, ok := strings.Cut(agentKey, ".")
	if !ok {
		t.Fatal("the issued Agent key has no prefix")
	}
	mismatch.Subject.Token = prefix + ".unissued-credential"
	rejected := f.request(f.serverURL, http.MethodPost, "/server/v1/authz/batch-check", applicationKey, "application/json", "",
		server.BatchCheckBody{Requests: []server.CheckBody{initial, mismatch}}, http.StatusUnauthorized)
	assertRejectedBatchCredential(t, rejected.body)

	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
	done := make(chan struct{})
	var barrierErr error
	go func() {
		defer close(done)
		barrierErr = releaseBatchAfterAgentExpiry(ctx, db, expiry)
	}()
	defer func() {
		cancel()
		<-done
	}()

	const requestID = "req_batch_agent_expiry"
	response := f.request(f.serverURL, http.MethodPost, "/server/v1/authz/batch-check", applicationKey, "application/json", "",
		server.BatchCheckBody{Requests: []server.CheckBody{first, second}}, http.StatusUnauthorized,
		http.Header{"X-Request-Id": {requestID}})
	<-done
	if barrierErr != nil {
		t.Fatal("batch did not reach the first item's audit before expiry", barrierErr)
	}
	assertRejectedBatchCredential(t, response.body)
	events := publicProcessData[[]audit.Event](t, f.request(f.opsURL, http.MethodGet, "/ops/v1/audit-logs?action=authz.check&request_id="+requestID,
		f.operatorToken, "", "", nil, http.StatusOK))
	if len(events) != 0 {
		t.Fatal("the failed batch committed the first item's deny audit")
	}
	var usageUnchanged bool
	if err := db.QueryRow(t.Context(), `SELECT last_used_at IS NULL FROM agent_credentials WHERE member_id = $1 AND kind = 'key'`, agentID).
		Scan(&usageUnchanged); err != nil || !usageUnchanged {
		t.Fatal("the failed batch committed the first item's credential usage")
	}
}

func assertRejectedBatchCredential(t *testing.T, response []byte) {
	t.Helper()
	var body struct {
		Data  json.RawMessage `json:"data"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(response, &body) != nil || body.Error.Code != "UNAUTHENTICATED" || len(body.Data) != 0 {
		t.Fatal("the batch must reject the credential and return no partial decisions")
	}
}

func releaseBatchAfterAgentExpiry(ctx context.Context, db *pgx.Conn, expiry time.Time) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
			AND classid = 0 AND objid = 732511 AND objsubid = 1 AND NOT granted)`).Scan(&blocked); err != nil {
			return err
		}
		if blocked {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	// Allow for small clock differences between the host and Docker.
	timer := time.NewTimer(time.Until(expiry.Add(250 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	_, err := db.Exec(ctx, "SELECT pg_advisory_unlock(732511)")
	return err
}
