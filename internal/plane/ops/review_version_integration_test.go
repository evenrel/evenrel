package ops

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/store"
)

func testPublicReviewVersion(t *testing.T, st *store.Store, mux http.Handler, token, session string) {
	const id = "app_review_version"
	const path = "/ops/v1/applications"
	if _, err := st.Pool.Exec(t.Context(), `INSERT INTO applications
		(id, space_id, name, client_id, visibility, review_status, human_oidc_enabled, pending_manifest_permissions)
		VALUES ($1, 'spc_public_review', 'Review version', $1, 'public', 'pending', true, '[]')`, id); err != nil {
		t.Fatal(err)
	}
	type review struct {
		ID        string   `json:"id"`
		Version   string   `json:"review_etag"`
		Effective []string `json:"manifest_permissions"`
		Pending   []string `json:"pending_manifest_permissions"`
	}
	list := func() review {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		var out struct{ Data []review }
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil {
			t.Fatalf("list returned HTTP %d", res.Code)
		}
		for _, item := range out.Data {
			if item.ID == id {
				if !regexp.MustCompile(`^"[a-f0-9]{64}"$`).MatchString(item.Version) {
					t.Fatal("missing strong review_etag")
				}
				return item
			}
		}
		t.Fatal("missing review")
		return review{}
	}
	seed := func(action, version string) {
		t.Helper()
		proof := map[string]any{"application_id": id, "review_etag": version}
		if action == "approve" {
			proof["manifest_permissions"] = []string{}
		}
		seedPublicReviewStepUp(t, st, session, "ops.applications."+action, proof)
	}
	decide := func(action string, status int, code string, versions ...string) review {
		t.Helper()
		body := ""
		if action == "approve" {
			body = `{"manifest_permissions":[]}`
		}
		req := httptest.NewRequest(http.MethodPost, path+"/"+id+"/"+action, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for _, version := range versions {
			req.Header.Add("If-Match", version)
		}
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		if res.Code != status || !strings.Contains(res.Body.String(), code) {
			t.Fatalf("%s returned HTTP %d, expected %d %s", action, res.Code, status, code)
		}
		var out struct{ Data review }
		if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Data
	}
	first := list()
	if first.Pending == nil || len(first.Pending) != 0 {
		t.Fatal("empty login-only proposal was omitted")
	}
	resubmit := func() {
		t.Helper()
		if _, err := st.Pool.Exec(t.Context(), `UPDATE applications SET pending_manifest_permissions='["auth.authz:check"]' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	resubmit()
	second := list()
	if second.Version == first.Version {
		t.Fatal("replacement proposal did not invalidate the review")
	}
	for _, action := range []string{"approve", "reject"} {
		seed(action, first.Version)
		decide(action, 412, "PRECONDITION_FAILED", first.Version)
		decide(action, 403, "STEP_UP_REQUIRED", second.Version)
		decide(action, 403, "STEP_UP_REQUIRED")
		for _, invalid := range [][]string{{""}, {"*"}, {"W/" + second.Version}, {second.Version, second.Version}} {
			seed(action, invalid[0])
			decide(action, 412, "PRECONDITION_FAILED", invalid...)
		}
	}
	if list().Version != second.Version {
		t.Fatal("failed review changed pending application")
	}
	seed("approve", second.Version)
	approved := decide("approve", 200, `"review_status":"approved"`, second.Version)
	if approved.Pending != nil || approved.Effective == nil || len(approved.Effective) != 0 ||
		approved.Version == second.Version || approved.Version != list().Version {
		t.Fatal("approval did not return the new login-only version")
	}
	decide("approve", 403, "STEP_UP_REQUIRED", second.Version)
	seed("reject", approved.Version)
	decide("reject", 409, "CONFLICT", approved.Version)
	resubmit()
	third := list()
	seed("reject", second.Version)
	decide("reject", 412, "PRECONDITION_FAILED", second.Version)
	seed("reject", third.Version)
	decide("reject", 200, `"accepted":true`, third.Version)
	if list().Version != approved.Version {
		t.Fatal("rejecting the proposal changed the live version")
	}
}
