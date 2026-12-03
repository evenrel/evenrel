package ops

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/jackc/pgx/v5"
	"github.com/plystra/auth/internal/audit"
	"github.com/plystra/auth/internal/factor"
	"github.com/plystra/auth/internal/ids"
	"github.com/plystra/auth/internal/operator"
	"github.com/plystra/auth/internal/route"
	"github.com/plystra/auth/internal/secret"
	"github.com/plystra/auth/internal/store"
	"github.com/plystra/auth/internal/testdb"
)

func TestOpsAuditQueryAuthorizationPaginationAndFailures(t *testing.T) {
	ctx := context.Background()
	harness, err := testdb.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = harness.Close(context.Background()) })
	database, err := harness.Clone(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	st, err := store.Open(ctx, database.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	admin, err := pgx.Connect(ctx, database.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	key, dataKey := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(dataKey); err != nil {
		t.Fatal(err)
	}
	svc, err := operator.New(st, &factor.Service{Store: st, DataKey: secret.New(string(dataKey))}, [][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	createOpsTestUser(t, st, "usr_audit_reader", `["ops:audit:read"]`)
	createOpsTestUser(t, st, "usr_audit_other", `["ops:users:manage"]`)
	reader, sessionID := createOpsTestSession(t, st, key, "usr_audit_reader", "r")
	other, _ := createOpsTestSession(t, st, key, "usr_audit_other", "o")
	mux := http.NewServeMux()
	(&API{Operators: svc}).Register(humago.New(mux, route.HumaConfig("ops audit test", "1.0.0")))
	request := func(token string, params url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/ops/v1/audit-logs?"+params.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, req)
		return out
	}
	type page struct {
		Data       []audit.Event `json:"data"`
		NextCursor string        `json:"next_cursor"`
	}
	decode := func(response *httptest.ResponseRecorder) page {
		t.Helper()
		if response.Code != http.StatusOK {
			t.Fatalf("audit query returned HTTP %d", response.Code)
		}
		if strings.Contains(response.Body.String(), reader) || strings.Contains(response.Body.String(), other) {
			t.Fatal("audit query exposed an operator credential")
		}
		var result page
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Data == nil {
			t.Fatal("audit query returned an invalid page")
		}
		return result
	}
	var matching []string
	for i := 0; i < 4; i++ {
		id := string(ids.New[ids.AuditID]("aud"))
		requestID := "req_audit_test"
		if i == 3 {
			requestID = "req_other"
		} else {
			matching = append(matching, id)
		}
		if _, err := st.Pool.Exec(ctx, `INSERT INTO audit_logs
			(id, occurred_at, actor_type, actor_id, action, resource_type, resource_id, outcome, request_id, user_id)
			VALUES ($1, '2026-01-01T00:00:00Z', 'user', 'usr_audit_target', 'auth.session.revoke', 'session', 'ses_target', 'success', $2, 'usr_audit_target')`, id, requestID); err != nil {
			t.Fatal(err)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(matching)))
	filter := url.Values{"action": {"auth.session.revoke"}, "request_id": {"req_audit_test"}, "user_id": {"usr_audit_target"}, "limit": {"2"}}
	if response := request(other, filter); response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "PERMISSION_DENIED") {
		t.Fatalf("unprivileged audit query returned HTTP %d", response.Code)
	}
	first := decode(request(reader, filter))
	if len(first.Data) != 2 || first.NextCursor == "" || first.Data[0].ID != matching[0] || first.Data[1].ID != matching[1] {
		t.Fatal("first audit page did not preserve the filter and descending tie order")
	}
	filter.Set("cursor", first.NextCursor)
	last := decode(request(reader, filter))
	if len(last.Data) != 1 || last.Data[0].ID != matching[2] || last.NextCursor != "" {
		t.Fatal("last audit page skipped or duplicated an event")
	}
	filter.Set("request_id", "req_other")
	if response := request(reader, filter); response.Code != http.StatusBadRequest {
		t.Fatalf("cursor outside the filter returned HTTP %d", response.Code)
	}
	filter.Set("cursor", "not-a-valid-cursor!")
	if response := request(reader, filter); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid cursor returned HTTP %d", response.Code)
	}
	filter.Set("cursor", base64.RawURLEncoding.EncodeToString([]byte("aud_missing")))
	if response := request(reader, filter); response.Code != http.StatusBadRequest {
		t.Fatalf("missing cursor returned HTTP %d", response.Code)
	}
	filter.Set("cursor", base64.RawURLEncoding.EncodeToString([]byte{'a', 'u', 'd', '_', 0xff}))
	if response := request(reader, filter); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid UTF-8 cursor returned HTTP %d", response.Code)
	}
	empty := decode(request(reader, url.Values{"request_id": {"req_absent"}}))
	if len(empty.Data) != 0 || empty.NextCursor != "" {
		t.Fatal("empty query returned data or a cursor")
	}
	if response := request(reader, url.Values{"limit": {"101"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("oversized limit returned HTTP %d", response.Code)
	}
	if response := request(reader, url.Values{"request_id": {"\x00"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid request identifier returned HTTP %d", response.Code)
	}
	if response := request(reader, url.Values{"request_id": {string([]byte{0xff})}}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid UTF-8 request identifier returned HTTP %d", response.Code)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE operators SET capabilities='["ops:users:manage"]' WHERE user_id='usr_audit_reader'`); err != nil {
		t.Fatal(err)
	}
	if response := request(reader, nil); response.Code != http.StatusForbidden {
		t.Fatalf("revoked audit capability returned HTTP %d", response.Code)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE operators SET capabilities='["ops:audit:read"]' WHERE user_id='usr_audit_reader'`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE FUNCTION reject_audit_query() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action='ops.audit.list' AND NEW.outcome='success' THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END; $$;
		CREATE TRIGGER reject_audit_query BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_audit_query()`); err != nil {
		t.Fatal(err)
	}
	if response := request(reader, nil); response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "ses_target") {
		t.Fatalf("audit write failure returned HTTP %d or partial results", response.Code)
	}
	if _, err := admin.Exec(ctx, `DROP TRIGGER reject_audit_query ON audit_logs; REVOKE SELECT ON audit_logs FROM plystra_auth_app`); err != nil {
		t.Fatal(err)
	}
	if response := request(reader, nil); response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "ses_target") {
		t.Fatalf("audit storage failure returned HTTP %d or partial results", response.Code)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT ON audit_logs TO plystra_auth_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE operator_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sessionID); err != nil {
		t.Fatal(err)
	}
	if response := request(reader, nil); response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked operator session returned HTTP %d", response.Code)
	}
	var logs string
	if err := st.Pool.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(a))::text, '') FROM audit_logs a WHERE action='ops.audit.list'`).Scan(&logs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs, `"success"`) || !strings.Contains(logs, `"failure"`) || strings.Contains(logs, reader) || strings.Contains(logs, other) {
		t.Fatal("query audit did not record safe success and failure events")
	}
}

func TestOpsAuditQueryRechecksExpiryAfterAuditWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	harness, err := testdb.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = harness.Close(context.Background()) })
	database, err := harness.Clone(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	st, err := store.Open(ctx, database.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	admin, err := pgx.Connect(ctx, database.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	key, dataKey := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(dataKey); err != nil {
		t.Fatal(err)
	}
	svc, err := operator.New(st, &factor.Service{Store: st, DataKey: secret.New(string(dataKey))}, [][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	createOpsTestUser(t, st, "usr_audit_expiry", `["ops:audit:read"]`)
	token, sessionID := createOpsTestSession(t, st, key, "usr_audit_expiry", "e")
	mux := http.NewServeMux()
	(&API{Operators: svc}).Register(humago.New(mux, route.HumaConfig("ops audit expiry", "1.0.0")))
	if _, err := admin.Exec(ctx, `CREATE FUNCTION wait_for_audit_query() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action='ops.audit.list' AND NEW.outcome='success' THEN PERFORM pg_advisory_xact_lock(934517); END IF; RETURN NEW; END; $$;
		CREATE TRIGGER wait_for_audit_query BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION wait_for_audit_query()`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `SELECT pg_advisory_lock(934517)`); err != nil {
		t.Fatal(err)
	}
	held := true
	defer func() {
		if held {
			_, _ = admin.Exec(context.Background(), `SELECT pg_advisory_unlock(934517)`)
		}
	}()
	var expires time.Time
	if err := st.Pool.QueryRow(ctx, `UPDATE operator_sessions SET access_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING access_expires_at`, sessionID).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/ops/v1/audit-logs", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, req)
		done <- out
	}()
	for {
		var started *time.Time
		if err := st.Pool.QueryRow(ctx, `SELECT min(query_start) FROM pg_stat_activity WHERE datname=current_database()
			AND wait_event_type='Lock' AND query LIKE '%AppendAudit%'`).Scan(&started); err != nil {
			t.Fatal(err)
		}
		if started != nil {
			if !started.Before(expires) {
				t.Fatal("audit query began waiting after session expiry")
			}
			break
		}
		select {
		case <-done:
			t.Fatal("audit query did not wait for its audit write")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := st.Pool.Exec(ctx, `SELECT pg_sleep(GREATEST(EXTRACT(EPOCH FROM ($1::timestamptz-clock_timestamp())),0)::double precision)`, expires); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `SELECT pg_advisory_unlock(934517)`); err != nil {
		t.Fatal(err)
	}
	held = false
	if out := <-done; out.Code != http.StatusUnauthorized || strings.Contains(out.Body.String(), `"data"`) {
		t.Fatalf("expired audit query returned HTTP %d or data", out.Code)
	}
	var count int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='ops.audit.list' AND outcome='success'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired query retained %d success audit records: %v", count, err)
	}
}
