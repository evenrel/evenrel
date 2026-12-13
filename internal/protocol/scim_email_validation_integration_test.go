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

func TestSCIMEmailRejectsUnfilterableValues(t *testing.T) {
	f := newSCIMFixture(t)
	server := httptest.NewServer(f.handler)
	t.Cleanup(server.Close)
	for _, tc := range []struct {
		name, email string
	}{
		{"control", "bad\u0085@example.test"},
		{"replacement", "bad\ufffd@example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"externalId": "email-" + tc.name, "userName": tc.name + "@example.test",
				"emails": []map[string]string{{"value": tc.email, "type": "work"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/scim/v2/"+f.directory.ID+"/Users", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
			req.Header.Set("Content-Type", "application/scim+json")
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("SCIM creation returned %d for an unfilterable email, want 400", resp.StatusCode)
			}
		})
	}
}

func TestSCIMEmailValidationIsAtomicAndDirectoryScoped(t *testing.T) {
	f := newSCIMFixture(t)
	other, err := f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other email directory"})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(f.handler)
	t.Cleanup(server.Close)
	request := func(method, path, token, version string, body []byte, want int) ([]byte, string) {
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
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	base := "/scim/v2/" + f.directory.ID + "/Users"
	token := f.directory.Token.Value()
	brokenUTF8 := []byte("{\"externalId\":\"invalid-utf8\",\"userName\":\"invalid-utf8@example.test\",\"emails\":[{\"value\":\"bad\xff@example.test\"}]}")
	request(http.MethodPost, base, token, "", brokenUTF8, http.StatusBadRequest)
	createdBody, version := request(http.MethodPost, base, token, "", encode(map[string]any{
		"externalId": "email-safe", "userName": "safe@example.test", "displayName": "Original", "active": true,
		"emails": []map[string]string{{"value": "étudiant@example.test", "type": "work"}, {"value": "home@example.test", "type": "home"}},
	}), http.StatusCreated)
	var created struct{ ID string }
	if err := json.Unmarshal(createdBody, &created); err != nil || created.ID == "" || version == "" {
		t.Fatal("valid international email creation omitted its resource or version")
	}
	path := base + "/" + created.ID
	patch := encode(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []map[string]any{
		{"op": "replace", "path": "displayName", "value": "Must not commit"},
		{"op": "replace", "path": `emails[type eq "work"].value`, "value": "bad\u0085@example.test"},
		{"op": "replace", "path": "active", "value": false},
	}})
	request(http.MethodPatch, path, token, version, patch, http.StatusBadRequest)
	request(http.MethodPatch, path, token, `W/"999"`, patch, http.StatusPreconditionFailed)
	request(http.MethodPut, path, token, version, encode(map[string]any{
		"externalId": "email-safe", "userName": "safe@example.test", "active": false,
		"emails": []map[string]string{{"value": "bad\ufffd@example.test", "type": "work"}},
	}), http.StatusBadRequest)
	currentBody, currentVersion := request(http.MethodGet, path, token, "", nil, http.StatusOK)
	if currentVersion != version || !bytes.Equal(currentBody, createdBody) {
		t.Fatal("a rejected compound PATCH or PUT changed the user or version")
	}
	filter := `emails.value eq "étudiant@example.test"`
	page, _ := request(http.MethodGet, base+"?"+url.Values{"filter": {filter}}.Encode(), token, "", nil, http.StatusOK)
	if !strings.Contains(string(page), `"totalResults":1`) {
		t.Fatal("valid international email was not searchable")
	}
	foreign := "/scim/v2/" + other.ID + "/Users/" + created.ID
	request(http.MethodGet, foreign, other.Token.Value(), "", nil, http.StatusNotFound)
	request(http.MethodGet, foreign, token, "", nil, http.StatusUnauthorized)
	f.store.Close()
	request(http.MethodGet, path, token, "", nil, http.StatusServiceUnavailable)
	request(http.MethodPatch, path, token, version, patch, http.StatusServiceUnavailable)
}
