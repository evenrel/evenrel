package protocol

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMGroupProjectionPreservesVersionAndDirectoryIsolation(t *testing.T) {
	f := newSCIMFixture(t)
	user := f.user(t, "projected-group-member", true)
	with := func(path string, query url.Values) string { return path + "?" + query.Encode() }
	read := func(body []byte) map[string]json.RawMessage {
		t.Helper()
		var resource map[string]json.RawMessage
		if err := json.Unmarshal(body, &resource); err != nil || resource["id"] == nil || resource["schemas"] == nil {
			t.Fatal("group projection omitted its ID or schema")
		}
		return resource
	}
	body, err := json.Marshal(map[string]any{
		"externalId": "projected-team", "displayName": "Private Team",
		"members": []map[string]string{{"value": user.ID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.request(t, http.MethodPost, with("Groups", url.Values{"attributes": {"displayName"}, "excludedAttributes": {"members"}}), string(body), "", http.StatusBadRequest)
	created := f.request(t, http.MethodPost, with("Groups", url.Values{"attributes": {"displayName"}}), string(body), "", http.StatusCreated)
	resource := read(created.Body.Bytes())
	if len(resource) != 3 || string(resource["displayName"]) != `"Private Team"` || created.Header().Get("ETag") == "" || created.Header().Get("Location") == "" {
		t.Fatal("projected group creation exposed unselected fields or lost metadata headers")
	}
	var id string
	if err := json.Unmarshal(resource["id"], &id); err != nil {
		t.Fatal(err)
	}
	path, version := "Groups/"+id, created.Header().Get("ETag")
	selected := with(path, url.Values{"attributes": {scimGroup + ":MEMBERS.value,meta.version"}})
	review := f.request(t, http.MethodGet, selected, "", "", http.StatusOK)
	resource = read(review.Body.Bytes())
	if len(resource) != 4 || string(resource["members"]) != `[{"value":"`+user.ID+`"}]` ||
		string(resource["meta"]) != `{"version":"`+strings.ReplaceAll(version, `"`, `\"`)+`"}` ||
		review.Header().Get("ETag") != version || review.Header().Get("Location") != created.Header().Get("Location") {
		t.Fatal("group detail did not preserve selected subattributes and metadata headers")
	}
	excluded := with(path, url.Values{"excludedAttributes": {"members.value,members.$ref,externalId,meta"}})
	redacted := f.request(t, http.MethodGet, excluded, "", "", http.StatusOK)
	resource = read(redacted.Body.Bytes())
	if len(resource) != 4 || string(resource["members"]) != `[{"type":"User"}]` || resource["externalId"] != nil ||
		resource["meta"] != nil || strings.Contains(redacted.Body.String(), user.ID) || redacted.Header().Get("ETag") != version {
		t.Fatal("group detail returned excluded attributes")
	}
	var page struct {
		TotalResults, ItemsPerPage int
		Resources                  []map[string]json.RawMessage
	}
	list := f.request(t, http.MethodGet, with("Groups", url.Values{
		"filter": {`id eq "` + id + `"`}, "attributes": {"displayName,meta.version"}, "count": {"1"},
	}), "", "", http.StatusOK)
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil || page.TotalResults != 1 || page.ItemsPerPage != 1 ||
		len(page.Resources) != 1 || len(page.Resources[0]) != 4 || page.Resources[0]["members"] != nil || page.Resources[0]["externalId"] != nil {
		t.Fatal("group list projection changed the result or exposed unselected fields")
	}
	searchBody, err := json.Marshal(map[string]any{
		"schemas": []string{scimSearchSchema}, "filter": `id eq "` + id + `"`, "attributes": []string{"displayName", "meta.version"},
	})
	if err != nil {
		t.Fatal(err)
	}
	search := f.request(t, http.MethodPost, "Groups/.search", string(searchBody), "", http.StatusOK)
	var searchPage struct {
		TotalResults, ItemsPerPage int
		Resources                  []map[string]json.RawMessage
	}
	if err := json.Unmarshal(search.Body.Bytes(), &searchPage); err != nil || searchPage.TotalResults != page.TotalResults ||
		searchPage.ItemsPerPage != page.ItemsPerPage || len(searchPage.Resources) != 1 || len(searchPage.Resources[0]) != len(page.Resources[0]) ||
		string(searchPage.Resources[0]["displayName"]) != string(page.Resources[0]["displayName"]) ||
		string(searchPage.Resources[0]["meta"]) != string(page.Resources[0]["meta"]) {
		t.Fatal("group search and list returned different projections")
	}
	other, err := f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other group directory"})
	if err != nil {
		t.Fatal(err)
	}
	foreign := f
	foreign.directory = other
	foreign.request(t, http.MethodGet, selected, "", "", http.StatusNotFound)
	for _, query := range []url.Values{
		{"attributes": {"displayName"}, "excludedAttributes": {"members"}},
		{"attributes": {"displayName", "meta"}},
		{"excludedAttributes": {"members,"}},
		{"attributes": {strings.Repeat("id,", 64) + "members"}},
	} {
		f.request(t, http.MethodGet, with(path, query), "", "", http.StatusBadRequest)
		f.request(t, http.MethodPatch, with(path, query), scimPatch(map[string]any{"op": "replace", "path": "displayName", "value": "Must not commit"}), version, http.StatusBadRequest)
	}
	if latest := f.request(t, http.MethodGet, path, "", "", http.StatusOK); latest.Header().Get("ETag") != version {
		t.Fatal("invalid group projection changed the resource version")
	}
	patch := scimPatch(map[string]any{"op": "replace", "path": "displayName", "value": "Updated"})
	changed := f.request(t, http.MethodPatch, with(path, url.Values{"attributes": {"id"}}), patch, version, http.StatusOK)
	if len(read(changed.Body.Bytes())) != 2 || changed.Header().Get("ETag") == version || changed.Header().Get("Location") != created.Header().Get("Location") {
		t.Fatal("projected group PATCH lost its new version or exposed fields")
	}
	f.request(t, http.MethodPatch, path, patch, version, http.StatusPreconditionFailed)
	replaced := f.request(t, http.MethodPut, with(path, url.Values{"excludedAttributes": {"members,meta"}}), string(body), changed.Header().Get("ETag"), http.StatusOK)
	resource = read(replaced.Body.Bytes())
	if resource["members"] != nil || resource["meta"] != nil || replaced.Header().Get("ETag") == changed.Header().Get("ETag") ||
		replaced.Header().Get("Location") != created.Header().Get("Location") {
		t.Fatal("projected group PUT did not return its current version without excluded data")
	}
}

func TestSCIMGroupProjectionFailsClosedWhenDatabaseUnavailable(t *testing.T) {
	f := newSCIMFixture(t)
	group := scimResource(t, f.request(t, http.MethodPost, "Groups", `{"externalId":"unavailable","displayName":"Unavailable"}`, "", http.StatusCreated))
	f.store.Close()
	for _, path := range []string{"Groups?attributes=displayName", "Groups/" + group.ID + "?attributes=displayName"} {
		res := f.request(t, http.MethodGet, path, "", "", http.StatusServiceUnavailable)
		if strings.Contains(res.Body.String(), group.ID) || !strings.Contains(res.Body.String(), `"status":"503"`) {
			t.Fatal("unavailable database returned group data or an invalid SCIM error")
		}
	}
}
