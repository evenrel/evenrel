package principal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestPublisherApplicationVersion(t *testing.T) {
	f := newApplicationListsFixture(t, "human")
	ctx := t.Context()
	type published struct {
		ID      string   `json:"id"`
		Tag     string   `json:"application_etag"`
		Live    []string `json:"manifest_permissions"`
		Pending []string `json:"pending_manifest_permissions"`
	}
	valid := regexp.MustCompile(`^"[0-9a-f]{64}"$`)
	list := func() published {
		t.Helper()
		res := f.request(ctx, "applications")
		var out struct{ Data []published }
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &out) != nil || len(out.Data) != 1 ||
			out.Data[0].ID != f.appID || !valid.MatchString(out.Data[0].Tag) {
			t.Fatalf("expected a versioned publisher view, got HTTP %d", res.Code)
		}
		return out.Data[0]
	}
	save := func(body string, matches ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/v1/applications/"+f.appID, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+f.token)
		req.Header.Set("Content-Type", "application/json")
		for _, value := range matches {
			req.Header.Add("If-Match", value)
		}
		res := httptest.NewRecorder()
		f.handler.ServeHTTP(res, req)
		return res
	}
	const change = `{"manifest_permissions":["auth.authz:check","auth.tokens:introspect"]}`
	initial := list()
	for _, matches := range [][]string{{""}, {"*"}, {"W/" + initial.Tag}, {initial.Tag, initial.Tag}, {initial.Tag + ", " + initial.Tag}} {
		if res := save(change, matches...); res.Code != http.StatusPreconditionFailed || !strings.Contains(res.Body.String(), "PRECONDITION_FAILED") {
			t.Fatalf("invalid publisher precondition returned %d", res.Code)
		}
	}
	if list().Tag != initial.Tag {
		t.Fatal("rejected requests changed the publisher view")
	}
	// Both editors reviewed the same private application. The locked row must
	// serialize their replacements and audit only the winning change.
	replies := make(chan *httptest.ResponseRecorder, 2)
	for _, body := range []string{change, `{"manifest_permissions":["auth.authz:check","auth.audit:write"]}`} {
		go func() { replies <- save(body, initial.Tag) }()
	}
	first, second := <-replies, <-replies
	if first.Code == http.StatusPreconditionFailed {
		first, second = second, first
	}
	var success struct{ Data published }
	saved := list()
	if first.Code != http.StatusOK || second.Code != http.StatusPreconditionFailed ||
		json.Unmarshal(first.Body.Bytes(), &success) != nil || success.Data.Tag != saved.Tag ||
		saved.Tag == initial.Tag || !slices.Equal(saved.Live, success.Data.Live) || len(saved.Live) != 2 {
		t.Fatalf("concurrent publisher saves returned %d and %d", first.Code, second.Code)
	}
	var count int
	if err := f.store.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='application.update' AND application_id=$1`, f.appID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected a single publisher audit, got %d (%v)", count, err)
	}
	if _, err := f.store.Pool.Exec(ctx, `UPDATE applications SET visibility='public', review_status='approved' WHERE id=$1`, f.appID); err != nil {
		t.Fatal(err)
	}
	public := list()
	if public.Tag == saved.Tag || save(`{"manifest_permissions":["auth.authz:check"]}`, public.Tag).Code != http.StatusOK {
		t.Fatal("could not propose a versioned public manifest")
	}
	proposed := list()
	if proposed.Tag == public.Tag || !slices.Equal(proposed.Live, public.Live) || !slices.Equal(proposed.Pending, initial.Live) ||
		save(change, public.Tag).Code != http.StatusPreconditionFailed || list().Tag != proposed.Tag {
		t.Fatal("a pending proposal was lost or published without review")
	}
	if res := save(`{"name":"Updated publisher name"}`); res.Code != http.StatusOK || list().Tag == proposed.Tag {
		t.Fatal("an unconditional native update must continue to work and invalidate older reviews")
	}
}
