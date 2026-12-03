package protocol

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestSCIMUserPatchPreservesVersionWhenNothingChanges(t *testing.T) {
	f := newSCIMFixture(t)
	type resource struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
		Meta        struct {
			Version      string `json:"version"`
			LastModified string `json:"lastModified"`
		} `json:"meta"`
	}
	decode := func(body []byte) resource {
		t.Helper()
		var user resource
		if err := json.Unmarshal(body, &user); err != nil || user.ID == "" || user.Meta.Version == "" || user.Meta.LastModified == "" {
			t.Fatal("SCIM response omitted user metadata")
		}
		return user
	}
	created := decode(f.request(t, http.MethodPost, "Users", `{
		"externalId":"retry-user", "userName":"retry-user@scim.test", "displayName":"Worker",
		"active":true, "name":{"givenName":"Ada"},
		"emails":[{"value":"work@scim.test","type":"work","primary":true}]
	}`, "", http.StatusCreated).Body.Bytes())
	path := "Users/" + created.ID
	duplicate := scimPatch(
		map[string]any{"op": "add", "path": "emails", "value": []map[string]any{{"value": "work@scim.test", "type": "work", "primary": true}}},
		map[string]any{"op": "add", "path": "name.givenName", "value": "Ada"},
		map[string]any{"op": "add", "path": "displayName", "value": "Worker"},
	)
	repeated := decode(f.request(t, http.MethodPatch, path, duplicate, created.Meta.Version, http.StatusOK).Body.Bytes())
	if repeated.Meta != created.Meta {
		t.Fatal("adding existing values changed the user's version or modification time")
	}
	current := decode(f.request(t, http.MethodGet, path, "", "", http.StatusOK).Body.Bytes())
	if current.Meta != created.Meta {
		t.Fatal("a no-op PATCH changed the persisted user metadata")
	}
	f.request(t, http.MethodPatch, path, duplicate, `W/"999"`, http.StatusPreconditionFailed)

	changed := decode(f.request(t, http.MethodPatch, path, scimPatch(
		map[string]any{"op": "add", "path": "emails", "value": []map[string]any{{"value": "work@scim.test", "type": "work", "primary": true}}},
		map[string]any{"op": "replace", "path": "displayName", "value": "Updated worker"},
	), created.Meta.Version, http.StatusOK).Body.Bytes())
	if changed.Meta.Version == created.Meta.Version || changed.DisplayName != "Updated worker" {
		t.Fatal("a mixed PATCH did not commit the actual change")
	}
	f.request(t, http.MethodPatch, path, duplicate, created.Meta.Version, http.StatusPreconditionFailed)
	f.request(t, http.MethodPatch, path, scimPatch(
		map[string]any{"op": "add", "path": "emails", "value": []map[string]any{{"value": "work@scim.test", "type": "work", "primary": true}}},
		map[string]any{"op": "replace", "path": `emails[type eq "missing"].value`, "value": "other@scim.test"},
	), changed.Meta.Version, http.StatusBadRequest)
	current = decode(f.request(t, http.MethodGet, path, "", "", http.StatusOK).Body.Bytes())
	if current.Meta != changed.Meta || current.DisplayName != changed.DisplayName {
		t.Fatal("a rejected mixed PATCH changed the user")
	}
}
