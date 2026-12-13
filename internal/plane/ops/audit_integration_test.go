package ops

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/operator"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/evenrel/evenrel/internal/testdb"
	"github.com/jackc/pgx/v5"
)

func newOpsAuditFixture(t *testing.T) (*store.Store, *pgx.Conn, http.Handler, string, string, string) {
	t.Helper()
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
	return st, admin, mux, reader, other, sessionID
}

func TestOpsAuditQueryAuthorizationPaginationAndFailures(t *testing.T) {
	ctx := context.Background()
	st, admin, mux, reader, other, sessionID := newOpsAuditFixture(t)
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
	if _, err := admin.Exec(ctx, `DROP TRIGGER reject_audit_query ON audit_logs; REVOKE SELECT ON audit_logs FROM evenrel_app`); err != nil {
		t.Fatal(err)
	}
	if response := request(reader, nil); response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "ses_target") {
		t.Fatalf("audit storage failure returned HTTP %d or partial results", response.Code)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT ON audit_logs TO evenrel_app`); err != nil {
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

func TestOpsAuditExportDownloadsOnlyAuthorizedCommittedPages(t *testing.T) {
	ctx := context.Background()
	st, admin, mux, reader, other, sessionID := newOpsAuditFixture(t)
	server := httptest.NewServer(route.Middleware(route.Ops, mux))
	defer server.Close()
	for i, id := range []string{"aud_export_1", "aud_export_2", "aud_export_3", "aud_export_4"} {
		user := "usr_target"
		if i == 3 {
			user = "usr_excluded"
		}
		if _, err := st.Pool.Exec(ctx, `INSERT INTO audit_logs
			(id, occurred_at, actor_type, actor_id, action, resource_type, resource_id, outcome, request_id, user_id, metadata, owner_chain)
			VALUES ($1, '2026-01-01T00:00:00Z', 'user', $2, 'auth.session.revoke', 'session', '=1+1', 'success', 'req_export_filter', $2,
			'{"password":"private-test-marker","nested":[{"email":"hidden@example.test"}],"owner_chain_complete":true,"api_key_id":"key_valid"}',
			'[{"member_id":"mem_owner","member_type":"human","space_id":"spc_owner"}]')`, id, user); err != nil {
			t.Fatal(err)
		}
	}
	download := func(token string, params url.Values, want int) (http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/ops/v1/audit-exports?"+params.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("download status=%d, want=%d, error=%v", res.StatusCode, want, err)
		}
		body := string(b)
		for _, hidden := range []string{reader, other, "private-test-marker", "hidden@example.test", "usr_excluded", "aud_export_4"} {
			if strings.Contains(body, hidden) {
				t.Fatal("audit export returned an excluded record or sensitive value")
			}
		}
		if want == http.StatusOK {
			if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Content-Type-Options") != "nosniff" ||
				res.Header.Get("Content-Disposition") != `attachment; filename="audit.`+params.Get("format")+`"` {
				t.Fatal("audit export did not use a safe attachment response")
			}
		} else if res.Header.Get("Content-Disposition") != "" || res.Header.Get("X-Next-Cursor") != "" ||
			!strings.Contains(body, `"error"`) || strings.Contains(body, "aud_export_") {
			t.Fatal("failed export returned a partial attachment or cursor")
		}
		return res.Header, body
	}
	filter := url.Values{"format": {"jsonl"}, "action": {"auth.session.revoke"}, "user_id": {"usr_target"}, "request_id": {"req_export_filter"}, "limit": {"2"}}
	download("", filter, http.StatusUnauthorized)
	download(other, filter, http.StatusForbidden)
	download(reader, nil, http.StatusBadRequest)
	download(reader, url.Values{"format": {"xml"}}, http.StatusBadRequest)
	download(reader, url.Values{"format": {"csv"}, "limit": {"101"}}, http.StatusBadRequest)
	firstHeader, first := download(reader, filter, http.StatusOK)
	cursor := firstHeader.Get("X-Next-Cursor")
	lines := strings.Split(first, "\n")
	if firstHeader.Get("Content-Type") != "application/x-ndjson; charset=utf-8" || cursor == "" || len(lines) != 3 || lines[2] != "" {
		t.Fatal("first JSONL page did not contain two complete event lines and a cursor")
	}
	for i, id := range []string{"aud_export_3", "aud_export_2"} {
		var event audit.Event
		if json.Unmarshal([]byte(lines[i]), &event) != nil || event.ID != id || event.ResourceID != "=1+1" ||
			len(event.OwnerChain) != 1 || event.OwnerChain[0].MemberID != "mem_owner" || !strings.Contains(string(event.Metadata), "key_valid") {
			t.Fatalf("JSONL row %d did not preserve the expected event and owner snapshot", i)
		}
	}
	filter.Set("cursor", cursor)
	if _, err := st.Pool.Exec(ctx, `UPDATE operators SET capabilities='[]' WHERE user_id='usr_audit_reader'`); err != nil {
		t.Fatal(err)
	}
	download(reader, filter, http.StatusForbidden)
	if _, err := st.Pool.Exec(ctx, `UPDATE operators SET capabilities='["ops:audit:read"]' WHERE user_id='usr_audit_reader'`); err != nil {
		t.Fatal(err)
	}
	lastHeader, last := download(reader, filter, http.StatusOK)
	if lastHeader.Get("X-Next-Cursor") != "" || strings.Count(last, "\n") != 1 || !strings.Contains(last, "aud_export_1") {
		t.Fatal("final JSONL page skipped or repeated an event")
	}
	filter.Set("request_id", "req_other")
	download(reader, filter, http.StatusBadRequest)
	filter.Set("request_id", "req_export_filter")
	filter.Del("cursor")
	filter.Set("format", "csv")
	header, body := download(reader, filter, http.StatusOK)
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || header.Get("Content-Type") != "text/csv; charset=utf-8" || header.Get("X-Next-Cursor") != cursor ||
		len(rows) != 3 || len(rows[0]) != 23 || rows[0][8] != "resource_id" || rows[1][8] != "'=1+1" ||
		rows[1][0] != "aud_export_3" || rows[2][0] != "aud_export_2" || !strings.Contains(rows[1][17], "mem_owner") {
		t.Fatalf("CSV attachment is invalid or unsafe: %v", err)
	}
	for _, format := range []string{"jsonl", "csv"} {
		header, body := download(reader, url.Values{"format": {format}, "request_id": {"req_missing"}}, http.StatusOK)
		if header.Get("X-Next-Cursor") != "" || format == "jsonl" && body != "" || format == "csv" && strings.Count(body, "\n") != 1 {
			t.Fatalf("unexpected empty %s export", format)
		}
	}
	if _, err := admin.Exec(ctx, `CREATE FUNCTION reject_audit_export() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action='ops.audit.export' AND NEW.outcome='success' THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END; $$;
		CREATE TRIGGER reject_audit_export BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_audit_export()`); err != nil {
		t.Fatal(err)
	}
	download(reader, filter, http.StatusServiceUnavailable)
	if _, err := st.Pool.Exec(ctx, `UPDATE operator_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sessionID); err != nil {
		t.Fatal(err)
	}
	download(reader, filter, http.StatusUnauthorized)
	var successes, failures int
	var traces string
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE outcome='success'), count(*) FILTER (WHERE outcome='failure'),
		jsonb_agg(to_jsonb(a))::text FROM audit_logs a WHERE action='ops.audit.export'`).Scan(&successes, &failures, &traces); err != nil {
		t.Fatal(err)
	}
	if successes != 5 || failures < 4 || strings.Contains(traces, reader) || strings.Contains(traces, "req_export_filter") ||
		strings.Contains(traces, cursor) || !strings.Contains(traces, "usr_audit_reader") || !strings.Contains(traces, firstHeader.Get("X-Request-ID")) {
		t.Fatalf("export audit missing or contained filters and credentials, successes=%d failures=%d", successes, failures)
	}
}

func TestOpsAuditQueryRechecksExpiryAfterAuditWait(t *testing.T) {
	for _, path := range []string{"/ops/v1/audit-logs", "/ops/v1/audit-exports?format=csv"} {
		t.Run(path, func(t *testing.T) { checkOpsAuditExpiry(t, path) })
	}
}

func checkOpsAuditExpiry(t *testing.T, path string) {
	t.Helper()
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
		BEGIN IF NEW.action IN ('ops.audit.list','ops.audit.export') AND NEW.outcome='success' THEN PERFORM pg_advisory_xact_lock(934517); END IF; RETURN NEW; END; $$;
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
		req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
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
	if out := <-done; out.Code != http.StatusUnauthorized || strings.Contains(out.Body.String(), `"data"`) || out.Header().Get("Content-Disposition") != "" {
		t.Fatalf("expired audit query returned HTTP %d or data", out.Code)
	}
	var count int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action IN ('ops.audit.list','ops.audit.export') AND outcome='success'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired query retained %d success audit records: %v", count, err)
	}
}
