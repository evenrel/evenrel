package protocol

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSCIMConditionalResourceReads(t *testing.T) {
	f := newSCIMFixture(t)
	server := httptest.NewServer(f.handler)
	t.Cleanup(server.Close)
	base := server.URL + "/scim/v2/" + f.directory.ID + "/"
	token := f.directory.Token.Value()
	read := func(t *testing.T, path, credential string, tags []string, status int) (http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		for _, tag := range tags {
			req.Header.Add("If-None-Match", tag)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatalf("conditional GET returned %d, want %d", resp.StatusCode, status)
		}
		return resp.Header, body
	}
	user := f.user(t, "conditional-user", true)
	group := scimResource(t, f.request(t, http.MethodPost, "Groups",
		`{"externalId":"conditional-group","displayName":"Conditional group"}`, "", http.StatusCreated))
	for _, tc := range []struct {
		collection string
		resource   scimTestResource
	}{{"Users", user}, {"Groups", group}} {
		t.Run(tc.collection, func(t *testing.T) {
			path := tc.collection + "/" + tc.resource.ID
			version := tc.resource.Meta.Version
			for _, tags := range [][]string{{version}, {"*"}, {`"old,tag"`, strings.TrimPrefix(version, "W/")}} {
				header, body := read(t, path+"?attributes=displayName", token, tags, http.StatusNotModified)
				if len(body) != 0 || header.Get("ETag") != version {
					t.Fatal("unchanged resource returned content or lost its validator")
				}
			}
			read(t, path, "invalid-test-token", []string{"*"}, http.StatusUnauthorized)
			read(t, path+"?attributes=displayName&excludedAttributes=meta", token, []string{version}, http.StatusBadRequest)
			for _, invalid := range []string{version + ", bad", "*," + version, `"old,tag"`} {
				read(t, path, token, []string{invalid}, http.StatusOK)
			}
			changed := scimResource(t, f.request(t, http.MethodPatch, path, scimPatch(map[string]any{
				"op": "replace", "path": "displayName", "value": "Conditional rename",
			}), version, http.StatusOK))
			header, body := read(t, path+"?attributes=displayName", token, []string{version}, http.StatusOK)
			var data struct{ DisplayName string }
			if json.Unmarshal(body, &data) != nil || data.DisplayName != "Conditional rename" || header.Get("ETag") != changed.Meta.Version || changed.Meta.Version == version {
				t.Fatal("stale validator did not return the current projection and version")
			}
			f.request(t, http.MethodDelete, path, "", changed.Meta.Version, http.StatusNoContent)
			read(t, path, token, []string{"*"}, http.StatusNotFound)
		})
	}
	f.store.Close()
	read(t, "Users/"+user.ID, token, []string{"*"}, http.StatusServiceUnavailable)
}
