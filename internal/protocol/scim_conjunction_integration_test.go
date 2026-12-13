package protocol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMConjunctiveLookupTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other conjunction directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(dir scimFixture, collection string, input any) scimTestResource {
		t.Helper()
		payload, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, collection, string(payload), "", http.StatusCreated))
	}
	user := func(dir scimFixture, name string) scimTestResource {
		t.Helper()
		profile := map[string]any{
			"externalId": name, "userName": name + "@scim.test", "displayName": "Operations and Support", "active": true,
			"emails": []map[string]string{{"value": "shared@scim.test", "type": "work"}},
		}
		if name != "conjunction-bob" {
			profile["name"] = map[string]string{"givenName": "Alex", "familyName": "Smith"}
			profile["title"] = "Engineer"
			profile["phoneNumbers"] = []map[string]any{{"value": "+1 202 555 0180", "primary": true}, {"value": "+1 202 555 0190", "type": "work", "display": "Desk"}}
		}
		return create(dir, "Users", profile)
	}
	alice, bob, outsider := user(f, "conjunction-alice"), user(f, "conjunction-bob"), user(other, "conjunction-outsider")
	group := func(dir scimFixture, name string, users ...string) scimTestResource {
		t.Helper()
		members := make([]map[string]string, 0, len(users))
		for _, id := range users {
			members = append(members, map[string]string{"value": id})
		}
		return create(dir, "Groups", map[string]any{"externalId": name, "displayName": name, "members": members})
	}
	first := group(f, "conjunction-first", alice.ID, bob.ID)
	second := group(f, "conjunction-second", alice.ID)
	group(f, "conjunction-empty")
	foreign := group(other, "conjunction-foreign", outsider.ID)

	lookup := func(dir scimFixture, method, collection, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "attributes": {"id,meta.version"}}
			response = dir.request(t, method, collection+"?"+query.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter,
				"startIndex": start, "count": count, "attributes": []string{"id", "meta.version"}})
			if err != nil {
				t.Fatal(err)
			}
			response = dir.request(t, method, collection+"/.search", string(body), "", http.StatusOK)
		}
		var page struct {
			Total     int                          `json:"totalResults"`
			Items     int                          `json:"itemsPerPage"`
			Start     int                          `json:"startIndex"`
			Resources []map[string]json.RawMessage `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != total || page.Items != len(want) ||
			page.Start != start || page.Resources == nil || len(page.Resources) != len(want) {
			t.Fatal("conjunctive page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, resource := range page.Resources {
			var id string
			if err := json.Unmarshal(resource["id"], &id); err != nil || len(resource) != 3 || resource["meta"] == nil {
				t.Fatal("conjunctive projection returned unexpected fields")
			}
			got = append(got, id)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("conjunctive results differ from current directory data")
		}
	}
	userFilter := `emails.value eq "SHARED@SCIM.TEST" and active eq true`
	groupFilter := `members.value eq "` + alice.ID + `" and displayName eq "CONJUNCTION-FIRST"`
	ordered := []string{alice.ID, bob.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, "Users", userFilter, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, "Users", userFilter, 2, 1, 2, ordered[1])
		lookup(f, method, "Users", userFilter, 1, 0, 2)
		lookup(other, method, "Users", userFilter, 1, 100, 1, outsider.ID)
		lookup(f, method, "Groups", groupFilter, 1, 100, 1, first.ID)
		lookup(f, method, "Groups", `members.value eq "`+alice.ID+`" and externalId eq "conjunction-second"`, 1, 100, 1, second.ID)
		lookup(other, method, "Groups", groupFilter, 1, 100, 0)
		lookup(other, method, "Groups", `id eq "`+foreign.ID+`" and members.value eq "`+outsider.ID+`"`, 1, 100, 1, foreign.ID)
		lookup(f, method, "Users", scimUser+`:groups.value eq "`+first.ID+`" and userName eq "conjunction-alice@scim.test"`, 1, 100, 1, alice.ID)
		lookup(f, method, "Users", "id pr and externalId pr and userName pr and displayName pr and active pr and meta.version pr", 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, "Users", scimUser+":TiTle PR and name pr and name.givenName pr and NAME.familyName PR", 1, 100, 1, alice.ID)
		lookup(f, method, "Users", "name.middleName pr", 1, 100, 0)
		lookup(f, method, "Users", "emails pr and emails.type pr and emails.value pr", 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, "Users", "emails.primary pr", 1, 100, 0)
		lookup(f, method, "Users", "phoneNumbers pr and phoneNumbers.type pr and phoneNumbers.display pr and phoneNumbers.primary pr", 1, 100, 1, alice.ID)
		lookup(f, method, "Users", "groups pr and groups.value pr and groups.$ref pr and groups.type pr", 2, 1, 2, ordered[1])
		lookup(f, method, "Groups", scimGroup+":members pr and members.value pr and members.$ref pr and members.type pr", 1, 100, 2, first.ID, second.ID)
		lookup(f, method, "Groups", "members pr", 1, 0, 2)
		lookup(other, method, "Groups", "members.value pr", 1, 100, 1, foreign.ID)
	}
	foreignToken := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?filter="+url.QueryEscape(userFilter), nil)
	foreignToken.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreignToken)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("conjunctive lookup accepted another directory's token")
	}
	for _, bad := range []string{
		`active eq true and active eq false`, `id eq "x" and userName co "x"`,
		`id eq "x" or active eq true`, `id eq "x" and ` + scimGroup + `:displayName eq "x"`,
		`name.unknown pr`, `members pr`, `title pr "value"`, `active pr and active eq false`,
		`title eq "New" and TITLE pr`, `groups[value eq "id"] and groups.value pr`,
		`phoneNumbers.type pr and phoneNumbers.type eq "work"`, `displayName co "A" and displayName pr`,
	} {
		response := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(response.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported conjunction did not return invalidFilter")
		}
	}
	currentAlice := scimResource(t, f.request(t, http.MethodGet, "Users/"+alice.ID, "", "", http.StatusOK))
	scimResource(t, f.request(t, http.MethodPatch, "Users/"+alice.ID,
		scimPatch(map[string]any{"op": "replace", "path": "active", "value": false},
			map[string]any{"op": "remove", "path": "name.givenName"},
			map[string]any{"op": "remove", "path": "title"}), currentAlice.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, "Users", userFilter, 1, 100, 1, bob.ID)
		lookup(f, method, "Users", `emails.value eq "shared@scim.test" and active eq false`, 1, 100, 1, alice.ID)
		lookup(f, method, "Users", "title pr", 1, 100, 0)
		lookup(f, method, "Users", "name.givenName pr", 1, 100, 0)
		lookup(f, method, "Users", "active pr and name.familyName pr and groups pr", 1, 100, 1, alice.ID)
		lookup(f, method, "Groups", groupFilter, 1, 100, 1, first.ID)
	}
	remove := scimPatch(map[string]any{"op": "remove", "path": `members[value eq "` + alice.ID + `"]`})
	f.request(t, http.MethodPatch, "Groups/"+first.ID, remove, `W/"999"`, http.StatusPreconditionFailed)
	first = scimResource(t, f.request(t, http.MethodPatch, "Groups/"+first.ID, remove, first.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, "Groups", groupFilter, 1, 100, 0)
		lookup(f, method, "Users", `groups.value eq "`+first.ID+`" and id eq "`+alice.ID+`"`, 1, 100, 0)
	}
	currentBob := scimResource(t, f.request(t, http.MethodGet, "Users/"+bob.ID, "", "", http.StatusOK))
	f.request(t, http.MethodDelete, "Users/"+bob.ID, "", currentBob.Meta.Version, http.StatusNoContent)
	currentAlice = scimResource(t, f.request(t, http.MethodGet, "Users/"+alice.ID, "", "", http.StatusOK))
	f.request(t, http.MethodDelete, "Users/"+alice.ID, "", currentAlice.Meta.Version, http.StatusNoContent)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, "Users", userFilter, 1, 100, 0)
		lookup(f, method, "Groups", groupFilter, 1, 100, 0)
		lookup(f, method, "Groups", "members pr", 1, 100, 0)
		lookup(other, method, "Users", userFilter, 1, 100, 1, outsider.ID)
	}
	f.store.Close()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		path, body := "Users?filter="+url.QueryEscape(userFilter), ""
		if method == http.MethodPost {
			path = "Users/.search"
			data, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": userFilter})
			if err != nil {
				t.Fatal(err)
			}
			body = string(data)
		}
		response := f.request(t, method, path, body, "", http.StatusServiceUnavailable)
		if strings.Contains(response.Body.String(), "shared@scim.test") || !strings.Contains(response.Body.String(), `"status":"503"`) {
			t.Fatal("database outage exposed a cached conjunctive result")
		}
	}
}
