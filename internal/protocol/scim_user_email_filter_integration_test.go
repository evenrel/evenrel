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

func TestSCIMUserEmailLookupTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other email directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(dir scimFixture, name string, emails []map[string]string) scimTestResource {
		t.Helper()
		body, err := json.Marshal(map[string]any{"externalId": name, "userName": name + "@scim.test", "active": true, "emails": emails})
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, "Users", string(body), "", http.StatusCreated))
	}
	alice := create(f, "email-alice", []map[string]string{{"value": "Alias@Scim.Test", "type": "work"}, {"value": "alias@scim.test", "type": "home"}})
	bob := create(f, "email-bob", []map[string]string{{"value": "alias@scim.test", "type": "work"}})
	outsider := create(other, "email-outsider", []map[string]string{{"value": "alias@scim.test", "type": "work"}})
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
			t.Fatal("email-filtered page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, user := range page.Resources {
			var id string
			if err := json.Unmarshal(user["id"], &id); err != nil || len(user) != 3 || user["meta"] == nil {
				t.Fatal("email-filtered projection returned unexpected attributes")
			}
			got = append(got, id)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("email-filtered users differ from current directory profiles")
		}
	}
	filter := `EmAiLs.VaLuE EQ "ALIAS@SCIM.TEST"`
	ordered := []string{alice.ID, bob.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, scimUser+":"+filter, 2, 1, 2, ordered[1])
		lookup(f, method, filter, 1, 0, 2)
		lookup(f, method, `emails.value eq "email-alice@scim.test"`, 1, 100, 0)
		lookup(other, method, filter, 1, 100, 1, outsider.ID)
	}
	foreignToken := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?filter="+url.QueryEscape(filter), nil)
	foreignToken.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreignToken)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("email lookup accepted a different directory's token")
	}
	for _, bad := range []string{`emails.value eq ""`, `emails.value eq null`, `emails.value ne "alias@scim.test"`,
		`emails.value eq "alias@scim.test" or id eq "x"`, `emails.value eq "\u0000"`, scimGroup + `:emails.value eq "alias@scim.test"`} {
		res := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported email filter did not return invalidFilter")
		}
	}
	f.request(t, http.MethodGet, "Groups?filter="+url.QueryEscape(filter), "", "", http.StatusBadRequest)
	path := "Users/" + alice.ID
	inactive := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), alice.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 2, alice.ID, bob.ID)
	}
	updated := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": "emails", "value": []map[string]string{{"value": "new@scim.test", "type": "work"}}}), inactive.Meta.Version, http.StatusOK))
	if updated.UserName != alice.UserName || updated.Active {
		t.Fatal("email profile update changed the login name or reactivated the user")
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 1, bob.ID)
		lookup(f, method, `emails.value eq "NEW@SCIM.TEST"`, 1, 100, 1, alice.ID)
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
		if strings.Contains(res.Body.String(), "alias@scim.test") || !strings.Contains(res.Body.String(), `"status":"503"`) {
			t.Fatal("database failure returned profile data or an invalid SCIM error")
		}
	}
}
