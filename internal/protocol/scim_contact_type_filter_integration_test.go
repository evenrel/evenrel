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

func TestSCIMContactTypeLookupTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other contact type directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(dir scimFixture, name string, emails, phones []map[string]string) scimTestResource {
		t.Helper()
		body, err := json.Marshal(map[string]any{"externalId": name, "userName": name + "@scim.test", "active": true, "emails": emails, "phoneNumbers": phones})
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, "Users", string(body), "", http.StatusCreated))
	}
	alice := create(f, "type-alice", []map[string]string{{"value": "a@scim.test", "type": "work"}, {"value": "home@scim.test", "type": "home"}},
		[]map[string]string{{"value": "111", "type": "mobile"}, {"value": "222", "type": "work"}})
	bob := create(f, "type-bob", []map[string]string{{"value": "b@scim.test", "type": "WORK"}}, []map[string]string{{"value": "333", "type": "work"}})
	outsider := create(other, "type-outsider", []map[string]string{{"value": "outside@scim.test", "type": "work"}}, nil)
	lookup := func(dir scimFixture, method, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "attributes": {"id,meta.version"}}
			response = dir.request(t, method, "Users?"+query.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter, "startIndex": start, "count": count, "attributes": []string{"id", "meta.version"}})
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
			t.Fatal("contact-type-filtered page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, user := range page.Resources {
			var id string
			if err := json.Unmarshal(user["id"], &id); err != nil || len(user) != 3 || user["meta"] == nil {
				t.Fatal("contact-type-filtered projection returned unexpected attributes")
			}
			got = append(got, id)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("contact-type-filtered users differ from current directory profiles")
		}
	}
	filter := `EmAiLs.TyPe EQ "WORK"`
	ordered := []string{alice.ID, bob.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, scimUser+":"+filter, 2, 1, 2, ordered[1])
		lookup(f, method, filter, 1, 0, 2)
		lookup(f, method, `phoneNumbers.type eq "MOBILE" and active eq true`, 1, 100, 1, alice.ID)
		lookup(f, method, `emails.type eq "work" and emails.value eq "home@scim.test"`, 1, 100, 1, alice.ID)
		lookup(other, method, filter, 1, 100, 1, outsider.ID)
	}
	unicodeUser := create(f, "type-unicode", []map[string]string{{"value": "unicode@scim.test", "type": "Σ"}}, []map[string]string{{"value": "444", "type": "K"}})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, `emails.type eq "ς" and phoneNumbers.type eq "k"`, 1, 100, 1, unicodeUser.ID)
	}
	foreign := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?filter="+url.QueryEscape(filter), nil)
	foreign.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreign)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("contact type lookup accepted a different directory's token")
	}
	for _, bad := range []string{`emails.type eq ""`, `phoneNumbers.type eq null`, `emails.type ne "work"`,
		`phoneNumbers.type eq "work" or active eq true`, `emails.type eq "\u0000"`,
		`emails.type eq "` + strings.Repeat("a", 65) + `"`, scimGroup + `:emails.type eq "work"`} {
		res := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported contact type filter did not return invalidFilter")
		}
	}
	f.request(t, http.MethodGet, "Groups?filter="+url.QueryEscape(filter), "", "", http.StatusBadRequest)
	path := "Users/" + alice.ID
	inactive := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), alice.Meta.Version, http.StatusOK))
	updated := scimResource(t, f.request(t, http.MethodPatch, path, scimPatch(
		map[string]any{"op": "replace", "path": `emails[type eq "work"].type`, "value": "other"},
		map[string]any{"op": "replace", "path": `phoneNumbers[type eq "mobile"].type`, "value": "fax"},
	), inactive.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 1, bob.ID)
		lookup(f, method, `emails.type eq "other" and phoneNumbers.type eq "fax" and active eq false`, 1, 100, 1, alice.ID)
	}
	f.request(t, http.MethodDelete, path, "", updated.Meta.Version, http.StatusNoContent)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, `emails.type eq "other"`, 1, 100, 0)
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
		if strings.Contains(res.Body.String(), bob.ID) || !strings.Contains(res.Body.String(), `"status":"503"`) {
			t.Fatal("database failure returned contact type search data or an invalid SCIM error")
		}
	}
}

func TestSCIMContactValuePathMatchesOneRecord(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other contact valuePath directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(dir scimFixture, name string, emails, phones []map[string]string) scimTestResource {
		t.Helper()
		body, err := json.Marshal(map[string]any{"externalId": name, "userName": name + "@scim.test", "active": true, "emails": emails, "phoneNumbers": phones})
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, "Users", string(body), "", http.StatusCreated))
	}
	alice := create(f, "valuepath-alice", []map[string]string{{"value": "office@scim.test", "type": "work"}, {"value": "shared@scim.test", "type": "home"}},
		[]map[string]string{{"value": "111", "type": "work"}, {"value": "Σ222", "type": "mobile"}})
	bob := create(f, "valuepath-bob", []map[string]string{{"value": "shared@scim.test", "type": "work"}}, []map[string]string{{"value": "Σ222", "type": "work"}})
	outsider := create(other, "valuepath-outsider", []map[string]string{{"value": "shared@scim.test", "type": "work"}}, nil)
	lookup := func(dir scimFixture, method, filter string, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			response = dir.request(t, method, "Users?"+url.Values{"filter": {filter}, "attributes": {"id"}}.Encode(), "", "", http.StatusOK)
		} else {
			body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter, "attributes": []string{"id"}})
			if err != nil {
				t.Fatal(err)
			}
			response = dir.request(t, method, "Users/.search", string(body), "", http.StatusOK)
		}
		var page struct {
			Total     int                   `json:"totalResults"`
			Resources []struct{ ID string } `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != total || page.Resources == nil || len(page.Resources) != len(want) {
			t.Fatal("contact valuePath page has incorrect total or resource count")
		}
		got := make([]string, 0, len(page.Resources))
		for _, user := range page.Resources {
			got = append(got, user.ID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("contact valuePath matched different contact records")
		}
	}
	email := `emails[type eq "WORK" and value eq "SHARED@SCIM.TEST"]`
	phone := `phoneNumbers[value eq "ς222" and type eq "work"]`
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, email, 1, bob.ID)
		lookup(f, method, scimUser+":"+email+` and active eq true`, 1, bob.ID)
		lookup(f, method, phone, 1, bob.ID)
		lookup(f, method, `emails[type eq "work"]`, 2, alice.ID, bob.ID)
		lookup(f, method, `phoneNumbers[value eq "ς222"]`, 2, alice.ID, bob.ID)
		lookup(other, method, email, 1, outsider.ID)
	}
	ordered := []string{alice.ID, bob.ID}
	slices.Sort(ordered)
	page := f.request(t, http.MethodGet, "Users?"+url.Values{"filter": {`emails[type eq "work"]`}, "startIndex": {"2"}, "count": {"1"}}.Encode(), "", "", http.StatusOK)
	var paged struct {
		Total     int                   `json:"totalResults"`
		Resources []struct{ ID string } `json:"Resources"`
	}
	if err := json.Unmarshal(page.Body.Bytes(), &paged); err != nil || paged.Total != 2 || len(paged.Resources) != 1 || paged.Resources[0].ID != ordered[1] {
		t.Fatal("contact valuePath pagination did not preserve the filtered total and order")
	}
	for _, bad := range []string{`emails[type eq "work" or value eq "shared@scim.test"]`,
		`emails[type eq "work" and type eq "home"]`, `emails[type eq "work" and value co "shared"]`,
		`emails[type eq "work"`, `phoneNumbers[type eq null]`, `emails[type eq "work"].value`,
		scimGroup + `:emails[type eq "work"]`} {
		res := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported contact valuePath did not return invalidFilter")
		}
	}
	f.request(t, http.MethodGet, "Groups?filter="+url.QueryEscape(email), "", "", http.StatusBadRequest)
	path := "Users/" + bob.ID
	updated := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": `emails[type eq "work"].type`, "value": "home"}), bob.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, email, 0)
		lookup(f, method, `emails[value eq "shared@scim.test" and type eq "home"]`, 2, alice.ID, bob.ID)
	}
	f.request(t, http.MethodDelete, path, "", updated.Meta.Version, http.StatusNoContent)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, `emails[value eq "shared@scim.test" and type eq "home"]`, 1, alice.ID)
	}
	foreign := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?filter="+url.QueryEscape(email), nil)
	foreign.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreign)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("valuePath lookup accepted a different directory's token")
	}
	f.store.Close()
	res := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(email), "", "", http.StatusServiceUnavailable)
	if strings.Contains(res.Body.String(), alice.ID) || !strings.Contains(res.Body.String(), `"status":"503"`) {
		t.Fatal("database failure exposed a contact valuePath result")
	}
}
