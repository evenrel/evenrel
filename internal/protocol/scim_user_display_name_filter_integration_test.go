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

func TestSCIMUserDisplayNameLookupTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other display-name directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(dir scimFixture, name, display string) scimTestResource {
		t.Helper()
		body, err := json.Marshal(map[string]any{"externalId": name, "userName": name + "@scim.test", "displayName": display, "active": true})
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, "Users", string(body), "", http.StatusCreated))
	}
	alice := create(f, "display-alice", `Team "Core"`)
	bob := create(f, "display-bob", `TEAM "CORE"`)
	outsider := create(other, "display-outsider", `Team "Core"`)
	lookup := func(dir scimFixture, method, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "attributes": {"id,meta.version"}}
			response = dir.request(t, method, "Users?"+query.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter,
				"startIndex": start, "count": count, "attributes": []string{"id", "meta.version"}})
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
			t.Fatal("display-name page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, user := range page.Resources {
			var id string
			if err := json.Unmarshal(user["id"], &id); err != nil || len(user) != 3 || user["meta"] == nil {
				t.Fatal("display-name projection returned unexpected attributes")
			}
			got = append(got, id)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("display-name results differ from the current directory")
		}
	}
	filter := `DiSpLaYnAmE EQ "team \"core\""`
	ordered := []string{alice.ID, bob.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, scimUser+":"+filter, 2, 1, 2, ordered[1])
		lookup(f, method, filter, 1, 0, 2)
		lookup(other, method, filter, 1, 100, 1, outsider.ID)
	}
	foreignToken := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?filter="+url.QueryEscape(filter), nil)
	foreignToken.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreignToken)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("display-name lookup accepted a different directory's token")
	}
	for _, bad := range []string{`displayName eq ""`, `displayName eq null`, `displayName ne "Team"`,
		`displayName eq "Team" or id eq "x"`, `displayName eq "\u0000"`, scimGroup + `:displayName eq "Team"`, `displayName eq "` + strings.Repeat("x", 257) + `"`} {
		res := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported display-name filter did not return invalidFilter")
		}
	}
	path := "Users/" + alice.ID
	inactive := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), alice.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 2, alice.ID, bob.ID)
	}
	updated := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": "displayName", "value": "Renamed"}), inactive.Meta.Version, http.StatusOK))
	if updated.UserName != alice.UserName || updated.Active {
		t.Fatal("display-name update changed login or reactivated the user")
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 1, bob.ID)
		lookup(f, method, `displayName eq "RENAMED"`, 1, 100, 1, alice.ID)
	}
	f.request(t, http.MethodDelete, path, "", updated.Meta.Version, http.StatusNoContent)
	f.request(t, http.MethodDelete, "Users/"+bob.ID, "", bob.Meta.Version, http.StatusNoContent)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 0)
		lookup(other, method, filter, 1, 100, 1, outsider.ID)
	}
	f.store.Close()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		path, body := "Users?filter="+url.QueryEscape(filter), ""
		if method == http.MethodPost {
			path = "Users/.search"
			data, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter})
			if err != nil {
				t.Fatal(err)
			}
			body = string(data)
		}
		res := f.request(t, method, path, body, "", http.StatusServiceUnavailable)
		if strings.Contains(res.Body.String(), "Core") || !strings.Contains(res.Body.String(), `"status":"503"`) {
			t.Fatal("database failure returned resource data or an invalid SCIM error")
		}
	}
}

func TestSCIMDisplayNameLookupUsesUnicodeCaseFold(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other Unicode display-name directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(dir scimFixture, collection, id, name string) scimTestResource {
		t.Helper()
		input := map[string]any{"externalId": id, "displayName": name}
		if collection == "Users" {
			input["userName"] = id + "@scim.test"
			input["active"] = true
		}
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, collection, string(body), "", http.StatusCreated))
	}
	users := []scimTestResource{create(f, "Users", "unicode-alice", "ΣΣ K Team"), create(f, "Users", "unicode-bob", "ςς k TEAM")}
	foreignUser := create(other, "Users", "unicode-foreign", "Σς K Team")
	groups := []scimTestResource{create(f, "Groups", "unicode-first", "ΣΣ K Team"), create(f, "Groups", "unicode-second", "ςς k TEAM")}
	foreignGroup := create(other, "Groups", "unicode-foreign-group", "Σς K Team")
	lookup := func(t *testing.T, dir scimFixture, method, collection, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "attributes": {"id"}}
			response = dir.request(t, method, collection+"?"+query.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter,
				"startIndex": start, "count": count, "attributes": []string{"id"}})
			if err != nil {
				t.Fatal(err)
			}
			response = dir.request(t, method, collection+"/.search", string(body), "", http.StatusOK)
		}
		var page struct {
			Total     int                   `json:"totalResults"`
			Items     int                   `json:"itemsPerPage"`
			Start     int                   `json:"startIndex"`
			Resources []struct{ ID string } `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != total || page.Items != len(want) ||
			page.Start != start || page.Resources == nil || len(page.Resources) != len(want) {
			t.Fatalf("%s %s display-name page: total=%d items=%d start=%d, want total=%d items=%d start=%d", method, collection, page.Total, page.Items, page.Start, total, len(want), start)
		}
		got := make([]string, 0, len(page.Resources))
		for _, resource := range page.Resources {
			got = append(got, resource.ID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("display-name results did not match the current directory")
		}
	}
	filter := `displayName eq "ςς k team"`
	for _, tc := range []struct {
		collection string
		schema     string
		resources  []scimTestResource
		foreign    scimTestResource
	}{
		{"Users", scimUser, users, foreignUser},
		{"Groups", scimGroup, groups, foreignGroup},
	} {
		t.Run(tc.collection, func(t *testing.T) {
			ordered := []string{tc.resources[0].ID, tc.resources[1].ID}
			slices.Sort(ordered)
			foreign := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/"+tc.collection+"?filter="+url.QueryEscape(filter), nil)
			foreign.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
			denied := httptest.NewRecorder()
			f.handler.ServeHTTP(denied, foreign)
			if denied.Code != http.StatusUnauthorized {
				t.Fatal("display-name lookup accepted a different directory's token")
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(t, f, method, tc.collection, filter, 1, 100, 2, tc.resources[0].ID, tc.resources[1].ID)
				lookup(t, f, method, tc.collection, tc.schema+":"+filter, 2, 1, 2, ordered[1])
				lookup(t, f, method, tc.collection, filter, 1, 0, 2)
				lookup(t, f, method, tc.collection, filter+` and id eq "`+tc.resources[0].ID+`"`, 1, 100, 1, tc.resources[0].ID)
				lookup(t, other, method, tc.collection, filter, 1, 100, 1, tc.foreign.ID)
			}
			path := tc.collection + "/" + tc.resources[0].ID
			updated := scimResource(t, f.request(t, http.MethodPatch, path,
				scimPatch(map[string]any{"op": "replace", "path": "displayName", "value": "Δ Team"}), tc.resources[0].Meta.Version, http.StatusOK))
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(t, f, method, tc.collection, filter, 1, 100, 1, tc.resources[1].ID)
				lookup(t, f, method, tc.collection, `displayName eq "δ team"`, 1, 100, 1, updated.ID)
			}
			remaining := tc.resources[1]
			if tc.collection == "Users" {
				remaining = scimResource(t, f.request(t, http.MethodPatch, tc.collection+"/"+remaining.ID,
					scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), remaining.Meta.Version, http.StatusOK))
				for _, method := range []string{http.MethodGet, http.MethodPost} {
					lookup(t, f, method, tc.collection, filter, 1, 100, 1, remaining.ID)
				}
			}
			f.request(t, http.MethodDelete, tc.collection+"/"+remaining.ID, "", remaining.Meta.Version, http.StatusNoContent)
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(t, f, method, tc.collection, filter, 1, 100, 0)
				lookup(t, other, method, tc.collection, filter, 1, 100, 1, tc.foreign.ID)
			}
		})
	}
	f.store.Close()
	for _, collection := range []string{"Users", "Groups"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path, body := collection+"?filter="+url.QueryEscape(filter), ""
			if method == http.MethodPost {
				data, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter})
				if err != nil {
					t.Fatal(err)
				}
				path, body = collection+"/.search", string(data)
			}
			res := f.request(t, method, path, body, "", http.StatusServiceUnavailable)
			if !strings.Contains(res.Body.String(), `"status":"503"`) || strings.Contains(res.Body.String(), foreignUser.ID) || strings.Contains(res.Body.String(), foreignGroup.ID) {
				t.Fatal("database failure did not fail the display-name lookup closed")
			}
		}
	}
}

func TestSCIMDisplayNameContainsTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other substring directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(t *testing.T, dir scimFixture, collection, id, name string) scimTestResource {
		t.Helper()
		input := map[string]any{"externalId": id, "displayName": name}
		if collection == "Users" {
			input["userName"] = id + "@scim.test"
			input["active"] = true
		}
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, collection, string(body), "", http.StatusCreated))
	}
	lookup := func(t *testing.T, dir scimFixture, method, collection, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "attributes": {"id"}}
			response = dir.request(t, method, collection+"?"+query.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter,
				"startIndex": start, "count": count, "attributes": []string{"id"}})
			if err != nil {
				t.Fatal(err)
			}
			response = dir.request(t, method, collection+"/.search", string(body), "", http.StatusOK)
		}
		var page struct {
			Total     int                   `json:"totalResults"`
			Items     int                   `json:"itemsPerPage"`
			Start     int                   `json:"startIndex"`
			Resources []struct{ ID string } `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != total || page.Items != len(want) ||
			page.Start != start || page.Resources == nil || len(page.Resources) != len(want) {
			t.Fatalf("%s %s substring page: total=%d items=%d start=%d, want total=%d items=%d start=%d", method, collection, page.Total, page.Items, page.Start, total, len(want), start)
		}
		got := make([]string, 0, len(page.Resources))
		for _, resource := range page.Resources {
			got = append(got, resource.ID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("display-name substring results differed from the current directory")
		}
	}
	for _, tc := range []struct {
		collection string
		schema     string
		prefix     string
	}{
		{"Users", scimUser, "contains-user"},
		{"Groups", scimGroup, "contains-group"},
	} {
		t.Run(tc.collection, func(t *testing.T) {
			first := create(t, f, tc.collection, tc.prefix+"-first", tc.prefix+"-first Σ Operations")
			second := create(t, f, tc.collection, tc.prefix+"-second", tc.prefix+"-second ς operations")
			foreign := create(t, other, tc.collection, tc.prefix+"-foreign", tc.prefix+"-foreign Σ Operations")
			literal := create(t, f, tc.collection, tc.prefix+"-literal", tc.prefix+" literal 100%_ \\ and ready")
			create(t, f, tc.collection, tc.prefix+"-decoy", tc.prefix+" literal 100xy ready")
			ordered := []string{first.ID, second.ID}
			slices.Sort(ordered)
			filter := `displayName co "ς op"`
			wrongToken := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/"+tc.collection+"?filter="+url.QueryEscape(filter), nil)
			wrongToken.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
			denied := httptest.NewRecorder()
			f.handler.ServeHTTP(denied, wrongToken)
			if denied.Code != http.StatusUnauthorized {
				t.Fatal("display-name substring search accepted a different directory's token")
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(t, f, method, tc.collection, filter, 1, 100, 2, first.ID, second.ID)
				lookup(t, f, method, tc.collection, tc.schema+`:DiSpLaYnAmE CO "ς OP"`, 2, 1, 2, ordered[1])
				lookup(t, f, method, tc.collection, filter, 1, 0, 2)
				lookup(t, f, method, tc.collection, filter+` and id eq "`+first.ID+`"`, 1, 100, 1, first.ID)
				lookup(t, other, method, tc.collection, filter, 1, 100, 1, foreign.ID)
				prefix := `displayName sw "` + strings.ToUpper(tc.prefix) + `-"`
				suffix := tc.schema + `:DISPLAYNAME EW "ς OPERATIONS"`
				lookup(t, f, method, tc.collection, prefix, 2, 1, 2, ordered[1])
				lookup(t, f, method, tc.collection, prefix, 1, 0, 2)
				lookup(t, f, method, tc.collection, suffix, 1, 100, 2, first.ID, second.ID)
				lookup(t, other, method, tc.collection, suffix, 1, 100, 1, foreign.ID)
				lookup(t, f, method, tc.collection, `displayName sw "ς op"`, 1, 100, 0)
				lookup(t, f, method, tc.collection, `displayName ew "ς op"`, 1, 100, 0)
				lookup(t, f, method, tc.collection, `displayName sw "`+tc.prefix+` literal 100%_"`, 1, 100, 1, literal.ID)
				lookup(t, f, method, tc.collection, `displayName ew "\\ and ready"`, 1, 100, 1, literal.ID)
				lookup(t, f, method, tc.collection, `displayName co "100%_"`, 1, 100, 1, literal.ID)
				lookup(t, f, method, tc.collection, `displayName co "\\ and"`, 1, 100, 1, literal.ID)
				lookup(t, f, method, tc.collection, `displayName co "%' OR true --"`, 1, 100, 0)
			}
			wrongSchema := scimGroup
			limit := 256
			if tc.collection == "Groups" {
				wrongSchema, limit = scimUser, 128
			}
			for _, bad := range []string{`displayName co ""`, `displayName co null`, `displayName co "\u0000"`,
				`displayName co "a" and displayName co "b"`, `displayName co "a" and displayName eq "b"`,
				`displayName eq "b" and displayName co "a"`, wrongSchema + `:displayName co "a"`,
				`displayName co "` + strings.Repeat("x", limit+1) + `"`} {
				res := f.request(t, http.MethodGet, tc.collection+"?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
				if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
					t.Fatal("unsupported display-name substring filter did not return invalidFilter")
				}
			}
			path := tc.collection + "/" + first.ID
			updated := scimResource(t, f.request(t, http.MethodPatch, path,
				scimPatch(map[string]any{"op": "replace", "path": "displayName", "value": tc.prefix + " renamed"}), first.Meta.Version, http.StatusOK))
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(t, f, method, tc.collection, filter, 1, 100, 1, second.ID)
				lookup(t, f, method, tc.collection, `displayName ew "ς Operations"`, 1, 100, 1, second.ID)
				lookup(t, f, method, tc.collection, `displayName sw "`+tc.prefix+` ren"`, 1, 100, 1, updated.ID)
				lookup(t, f, method, tc.collection, `displayName co "RENAM"`, 1, 100, 1, updated.ID)
			}
			if tc.collection == "Users" {
				second = scimResource(t, f.request(t, http.MethodPatch, tc.collection+"/"+second.ID,
					scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), second.Meta.Version, http.StatusOK))
				for _, method := range []string{http.MethodGet, http.MethodPost} {
					lookup(t, f, method, tc.collection, filter+` and active eq false`, 1, 100, 1, second.ID)
				}
			}
			f.request(t, http.MethodDelete, tc.collection+"/"+second.ID, "", second.Meta.Version, http.StatusNoContent)
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(t, f, method, tc.collection, filter, 1, 100, 0)
				lookup(t, other, method, tc.collection, filter, 1, 100, 1, foreign.ID)
				lookup(t, f, method, tc.collection, `displayName ew "ς Operations"`, 1, 100, 0)
				lookup(t, other, method, tc.collection, `displayName ew "ς Operations"`, 1, 100, 1, foreign.ID)
			}
		})
	}
	f.store.Close()
	for _, collection := range []string{"Users", "Groups"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			filter := `displayName co "ς op"`
			path, body := collection+"?filter="+url.QueryEscape(filter), ""
			if method == http.MethodPost {
				data, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter})
				if err != nil {
					t.Fatal(err)
				}
				path, body = collection+"/.search", string(data)
			}
			res := f.request(t, method, path, body, "", http.StatusServiceUnavailable)
			if !strings.Contains(res.Body.String(), `"status":"503"`) {
				t.Fatal("database failure did not fail the substring lookup closed")
			}
		}
	}
}
