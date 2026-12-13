package protocol

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMUsernameFilterFindsEscapedValues(t *testing.T) {
	f := newSCIMFixture(t)
	other, err := f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other username directory"})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(f.handler)
	t.Cleanup(server.Close)
	request := func(t *testing.T, method, path, token, version string, body []byte, want int) ([]byte, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/scim+json")
		if version != "" {
			req.Header.Set("If-Match", version)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s returned %d, want %d", method, resp.StatusCode, want)
		}
		return data, resp.Header.Get("ETag")
	}
	encode := func(t *testing.T, value any) []byte {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	base := "/scim/v2/" + f.directory.ID + "/Users"
	otherBase := "/scim/v2/" + other.ID + "/Users"
	token := f.directory.Token.Value()
	for _, tc := range []struct {
		name, username string
	}{
		{"quoted", `"quoted"@example.test`},
		{"backslash", `"back\\slash"@example.test`},
		{"sql-text", `"'or'1'='1"@example.test`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := encode(t, map[string]any{"externalId": tc.name, "userName": tc.username, "active": true})
			var created struct{ ID string }
			createdBody, version := request(t, http.MethodPost, base, token, "", body, http.StatusCreated)
			if err := json.Unmarshal(createdBody, &created); err != nil || created.ID == "" || version == "" {
				t.Fatal("SCIM creation did not return a user ID")
			}
			literal := encode(t, tc.username)
			filter := "userName eq " + string(literal)
			lookup := func(method, collection, credential, expression string, wantTotal int, wantID string) {
				t.Helper()
				path := collection
				var payload []byte
				if method == http.MethodGet {
					path += "?" + url.Values{"filter": {expression}}.Encode()
				} else {
					path += "/.search"
					payload = encode(t, map[string]any{"schemas": []string{scimSearchSchema}, "filter": expression})
				}
				response, _ := request(t, method, path, credential, "", payload, http.StatusOK)
				var page struct {
					Total     int `json:"totalResults"`
					Resources []struct{ ID string }
				}
				if err := json.Unmarshal(response, &page); err != nil || page.Total != wantTotal || len(page.Resources) != wantTotal || wantTotal == 1 && page.Resources[0].ID != wantID {
					t.Fatal("escaped username returned the wrong directory users")
				}
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(method, base, token, filter, 1, created.ID)
				lookup(method, base, token, scimUser+":"+filter+" and active eq true", 1, created.ID)
				lookup(method, otherBase, other.Token.Value(), filter, 0, "")
			}
			request(t, http.MethodGet, otherBase+"?"+url.Values{"filter": {filter}}.Encode(), token, "", nil, http.StatusUnauthorized)
			for _, invalid := range []string{filter + " or active eq true", strings.TrimSuffix(filter, `"`)} {
				response, _ := request(t, http.MethodGet, base+"?"+url.Values{"filter": {invalid}}.Encode(), token, "", nil, http.StatusBadRequest)
				if !strings.Contains(string(response), `"scimType":"invalidFilter"`) {
					t.Fatal("invalid expression did not fail closed")
				}
			}
			userPath := base + "/" + created.ID
			patch := func(credential, current string, operations []map[string]any, status int) (struct{ Active bool }, string) {
				t.Helper()
				response, next := request(t, http.MethodPatch, userPath, credential, current, encode(t, map[string]any{
					"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": operations,
				}), status)
				var user struct{ Active bool }
				if status == http.StatusOK && json.Unmarshal(response, &user) != nil {
					t.Fatal("invalid updated user")
				}
				return user, next
			}
			inactive, next := patch(token, version, []map[string]any{{"op": "replace", "path": "active", "value": false}}, http.StatusOK)
			if inactive.Active || next == "" || next == version {
				t.Fatal("quoted username prevented deactivation or versioning")
			}
			patch(token, version, []map[string]any{{"op": "replace", "path": "active", "value": true}}, http.StatusPreconditionFailed)
			lookup(http.MethodGet, base, token, filter+" and active eq true", 0, "")
			lookup(http.MethodPost, base, token, filter+" and active eq false", 1, created.ID)
			_, renamed := patch(token, next, []map[string]any{{"op": "replace", "path": "userName", "value": "repaired-" + tc.name + "@example.test"}}, http.StatusOK)
			lookup(http.MethodGet, base, token, filter, 0, "")
			lookup(http.MethodPost, base, token, `userName eq "repaired-`+tc.name+`@example.test"`, 1, created.ID)
			request(t, http.MethodDelete, userPath, token, renamed, nil, http.StatusNoContent)
			lookup(http.MethodGet, base, token, `userName eq "repaired-`+tc.name+`@example.test"`, 0, "")
		})
	}
	f.store.Close()
	filter := `userName eq "\"quoted\"@example.test"`
	request(t, http.MethodGet, base+"?"+url.Values{"filter": {filter}}.Encode(), token, "", nil, http.StatusServiceUnavailable)
	request(t, http.MethodPost, base+"/.search", token, "", encode(t, map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter}), http.StatusServiceUnavailable)
}
