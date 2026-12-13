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

func TestSCIMGroupMemberLookupTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other member directory"})
	if err != nil {
		t.Fatal(err)
	}
	alice, bob := f.user(t, "membership-alice", true), f.user(t, "membership-bob", true)
	outsider := other.user(t, "membership-outsider", true)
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
	foreign := create(other, "foreign-team", outsider.ID)
	first := create(f, "first-team", alice.ID, bob.ID)
	second := create(f, "second-team", alice.ID)
	third := create(f, "third-team", bob.ID)
	lookup := func(dir scimFixture, method, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "excludedAttributes": {"members"}}
			response = dir.request(t, method, "Groups?"+query.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter,
				"startIndex": start, "count": count, "excludedAttributes": []string{"members"}})
			if err != nil {
				t.Fatal(err)
			}
			response = dir.request(t, method, "Groups/.search", string(body), "", http.StatusOK)
		}
		var page struct {
			Total     int                          `json:"totalResults"`
			Items     int                          `json:"itemsPerPage"`
			Start     int                          `json:"startIndex"`
			Resources []map[string]json.RawMessage `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != total || page.Items != len(want) || page.Start != start || page.Resources == nil || len(page.Resources) != len(want) {
			t.Fatal("member-filtered group page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, group := range page.Resources {
			var id string
			if err := json.Unmarshal(group["id"], &id); err != nil || group["members"] != nil || group["meta"] == nil {
				t.Fatal("member-filtered projection omitted metadata or exposed members")
			}
			got = append(got, id)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("member-filtered groups differ from the directory relationships")
		}
	}
	aliceFilter := `MeMbErS.VaLuE EQ "\u0064` + alice.ID[1:] + `"`
	memberPath := `MeMbErS[VaLuE EQ "\u0064` + alice.ID[1:] + `"]`
	bobFilter := `members.value eq "` + bob.ID + `"`
	ordered := []string{first.ID, second.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, aliceFilter, 1, 100, 2, first.ID, second.ID)
		lookup(f, method, scimGroup+":"+aliceFilter, 1, 100, 2, first.ID, second.ID)
		lookup(other, method, scimGroup+":"+aliceFilter, 1, 100, 0)
		lookup(f, method, aliceFilter, 2, 1, 2, ordered[1])
		lookup(f, method, scimGroup+":"+memberPath, 2, 1, 2, ordered[1])
		lookup(other, method, memberPath, 1, 100, 0)
		lookup(f, method, bobFilter, 1, 0, 2)
		lookup(f, method, `members.value eq "`+outsider.ID+`"`, 1, 100, 0)
		lookup(other, method, aliceFilter, 1, 100, 0)
		lookup(other, method, `members.value eq "`+outsider.ID+`"`, 1, 100, 1, foreign.ID)
		lookup(f, method, `members.value eq "`+strings.ToUpper(alice.ID)+`"`, 1, 100, 0)
		lookup(f, method, `members.value eq " `+alice.ID+`"`, 1, 100, 0)
	}
	foreignToken := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Groups?filter="+url.QueryEscape(aliceFilter), nil)
	foreignToken.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreignToken)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("member lookup accepted a different directory's token")
	}
	for _, bad := range []string{`members eq "x"`, `members.value ne "x"`, `members.value eq ""`, `members.value eq null`,
		`members[value eq "x"`, `members[type eq "User"]`, `members[value ne "x"]`, `members[value eq "x" and type eq "User"]`,
		`members[value eq "x"] and members.value eq "x"`, `members[value eq "` + strings.Repeat("x", 512) + `"]`,
		`members.value eq "x" or members.value eq "y"`, `members.value eq "\u0000"`, `members.value eq "` + strings.Repeat("x", 513) + `"`} {
		res := f.request(t, http.MethodGet, "Groups?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported member filter did not return invalidFilter")
		}
	}
	f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(aliceFilter), "", "", http.StatusBadRequest)
	f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(memberPath), "", "", http.StatusBadRequest)
	invalidSearch, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": `members.value ne "x"`})
	if err != nil {
		t.Fatal(err)
	}
	invalid := f.request(t, http.MethodPost, "Groups/.search", string(invalidSearch), "", http.StatusBadRequest)
	if !strings.Contains(invalid.Body.String(), `"scimType":"invalidFilter"`) {
		t.Fatal("invalid member search did not return invalidFilter")
	}
	currentBob := scimResource(t, f.request(t, http.MethodGet, "Users/"+bob.ID, "", "", http.StatusOK))
	inactive := scimResource(t, f.request(t, http.MethodPatch, "Users/"+bob.ID,
		scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), currentBob.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, bobFilter, 1, 100, 2, first.ID, third.ID)
	}
	first = scimResource(t, f.request(t, http.MethodPatch, "Groups/"+first.ID,
		scimPatch(map[string]any{"op": "remove", "path": `members[value eq "` + alice.ID + `"]`}), first.Meta.Version, http.StatusOK))
	lookup(f, http.MethodGet, aliceFilter, 1, 100, 1, second.ID)
	lookup(f, http.MethodGet, memberPath, 1, 100, 1, second.ID)
	f.request(t, http.MethodDelete, "Groups/"+second.ID, "", second.Meta.Version, http.StatusNoContent)
	lookup(f, http.MethodPost, aliceFilter, 1, 100, 0)
	f.request(t, http.MethodDelete, "Users/"+bob.ID, "", inactive.Meta.Version, http.StatusNoContent)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, bobFilter, 1, 100, 0)
	}
	for _, group := range []scimTestResource{first, third} {
		current := scimResource(t, f.request(t, http.MethodGet, "Groups/"+group.ID, "", "", http.StatusOK))
		if current.Meta.Version == group.Meta.Version || len(current.Members) != 0 {
			t.Fatal("user deletion did not remove and version the directory group relation")
		}
	}
}
