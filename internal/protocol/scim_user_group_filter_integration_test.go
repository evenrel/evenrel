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

func TestSCIMUserGroupLookupTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other user directory"})
	if err != nil {
		t.Fatal(err)
	}
	alice, bob, carol := f.user(t, "group-lookup-alice", true), f.user(t, "group-lookup-bob", true), f.user(t, "group-lookup-carol", true)
	outsider := other.user(t, "group-lookup-outsider", true)
	create := func(dir scimFixture, name string, users ...string) scimTestResource {
		t.Helper()
		members := make([]map[string]string, 0, len(users))
		for _, id := range users {
			members = append(members, map[string]string{"value": id})
		}
		body, err := json.Marshal(map[string]any{"externalId": name, "displayName": name, "members": members})
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, "Groups", string(body), "", http.StatusCreated))
	}
	foreign := create(other, "foreign-users", outsider.ID)
	team := create(f, "lookup-team", alice.ID, bob.ID)
	second := create(f, "other-lookup-team", carol.ID)
	lookup := func(dir scimFixture, method, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "excludedAttributes": {"groups"}}
			response = dir.request(t, method, "Users?"+query.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter,
				"startIndex": start, "count": count, "excludedAttributes": []string{"groups"}})
			if err != nil {
				t.Fatal(err)
			}
			response = dir.request(t, method, "Users/.search", string(body), "", http.StatusOK)
		}
		var page struct {
			Total     int                          `json:"totalResults"`
			Items     int                          `json:"itemsPerPage"`
			Start     int                          `json:"startIndex"`
			Resources []map[string]json.RawMessage `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != total || page.Items != len(want) || page.Start != start || page.Resources == nil || len(page.Resources) != len(want) {
			t.Fatal("group-filtered user page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, user := range page.Resources {
			var id string
			if err := json.Unmarshal(user["id"], &id); err != nil || user["groups"] != nil || user["meta"] == nil {
				t.Fatal("group-filtered projection omitted metadata or exposed groups")
			}
			got = append(got, id)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("group-filtered users differ from the directory relationships")
		}
	}
	teamFilter := `GrOuPs.VaLuE EQ "\u0064` + team.ID[1:] + `"`
	groupPath := `GrOuPs[VaLuE EQ "\u0064` + team.ID[1:] + `"]`
	otherFilter := `groups.value eq "` + second.ID + `"`
	ordered := []string{alice.ID, bob.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, teamFilter, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, scimUser+":"+teamFilter, 1, 100, 2, alice.ID, bob.ID)
		lookup(other, method, scimUser+":"+teamFilter, 1, 100, 0)
		lookup(f, method, teamFilter, 2, 1, 2, ordered[1])
		lookup(f, method, scimUser+":"+groupPath, 2, 1, 2, ordered[1])
		lookup(other, method, groupPath, 1, 100, 0)
		lookup(f, method, teamFilter, 1, 0, 2)
		lookup(f, method, `groups.value eq "`+foreign.ID+`"`, 1, 100, 0)
		lookup(other, method, teamFilter, 1, 100, 0)
		lookup(other, method, `groups.value eq "`+foreign.ID+`"`, 1, 100, 1, outsider.ID)
		lookup(f, method, `groups.value eq "`+strings.ToUpper(team.ID)+`"`, 1, 100, 0)
		lookup(f, method, `groups.value eq " `+team.ID+`"`, 1, 100, 0)
	}
	foreignToken := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?filter="+url.QueryEscape(teamFilter), nil)
	foreignToken.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreignToken)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("group lookup accepted a different directory's token")
	}
	for _, bad := range []string{`groups eq "x"`, `groups.value ne "x"`, `groups.value eq ""`, `groups.value eq null`,
		`groups.value eq "x" or groups.value eq "y"`, `groups.value eq "\u0000"`, `groups.value eq "` + strings.Repeat("x", 513) + `"`} {
		res := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported group filter did not return invalidFilter")
		}
	}
	f.request(t, http.MethodGet, "Groups?filter="+url.QueryEscape(teamFilter), "", "", http.StatusBadRequest)
	invalidSearch, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": `groups.value ne "x"`})
	if err != nil {
		t.Fatal(err)
	}
	invalid := f.request(t, http.MethodPost, "Users/.search", string(invalidSearch), "", http.StatusBadRequest)
	if !strings.Contains(invalid.Body.String(), `"scimType":"invalidFilter"`) {
		t.Fatal("invalid group search did not return invalidFilter")
	}
	currentBob := scimResource(t, f.request(t, http.MethodGet, "Users/"+bob.ID, "", "", http.StatusOK))
	f.request(t, http.MethodPatch, "Users/"+bob.ID,
		scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), currentBob.Meta.Version, http.StatusOK)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, teamFilter, 1, 100, 2, alice.ID, bob.ID)
	}
	team = scimResource(t, f.request(t, http.MethodPatch, "Groups/"+team.ID,
		scimPatch(map[string]any{"op": "remove", "path": `members[value eq "` + bob.ID + `"]`}), team.Meta.Version, http.StatusOK))
	lookup(f, http.MethodGet, teamFilter, 1, 100, 1, alice.ID)
	lookup(f, http.MethodPost, groupPath, 1, 100, 1, alice.ID)
	currentAlice := scimResource(t, f.request(t, http.MethodGet, "Users/"+alice.ID, "", "", http.StatusOK))
	f.request(t, http.MethodDelete, "Users/"+alice.ID, "", currentAlice.Meta.Version, http.StatusNoContent)
	lookup(f, http.MethodPost, teamFilter, 1, 100, 0)
	lookup(f, http.MethodGet, otherFilter, 1, 100, 1, carol.ID)
	f.request(t, http.MethodDelete, "Groups/"+second.ID, "", second.Meta.Version, http.StatusNoContent)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, otherFilter, 1, 100, 0)
		lookup(other, method, `groups.value eq "`+foreign.ID+`"`, 1, 100, 1, outsider.ID)
	}
}
