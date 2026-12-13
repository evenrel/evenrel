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

func TestSCIMContactPresenceFiltersFollowDirectoryProfiles(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other contact directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(directory scimFixture, name string, email, phone, active bool) scimTestResource {
		t.Helper()
		body := map[string]any{"externalId": name, "userName": name + "@scim.test", "active": active}
		if email {
			body["emails"] = []map[string]string{{"value": name + "-contact@scim.test", "type": "work"}}
		}
		if phone {
			body["phoneNumbers"] = []map[string]string{{"value": "+1 202 555 0180", "type": "work"}}
		}
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, directory.request(t, http.MethodPost, "Users", string(payload), "", http.StatusCreated))
	}
	both := create(f, "presence-both", true, true, true)
	emailOnly := create(f, "presence-email", true, false, true)
	phoneOnly := create(f, "presence-phone", false, true, false)
	create(f, "presence-none", false, false, true)
	outsider := create(other, "presence-outsider", true, true, true)
	lookup := func(directory scimFixture, method, filter string, start, count, total int, want ...string) {
		t.Helper()
		var response *httptest.ResponseRecorder
		if method == http.MethodGet {
			query := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}, "attributes": {"id"}}
			response = directory.request(t, method, "Users?"+query.Encode(), "", "", http.StatusOK)
		} else {
			payload, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter,
				"startIndex": start, "count": count, "attributes": []string{"id"}})
			if err != nil {
				t.Fatal(err)
			}
			response = directory.request(t, method, "Users/.search", string(payload), "", http.StatusOK)
		}
		var page struct {
			Total     int `json:"totalResults"`
			Items     int `json:"itemsPerPage"`
			Start     int `json:"startIndex"`
			Resources []struct {
				ID string `json:"id"`
			} `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != total || page.Items != len(want) ||
			page.Start != start || page.Resources == nil || len(page.Resources) != len(want) {
			t.Fatal("contact presence page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, resource := range page.Resources {
			got = append(got, resource.ID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("contact presence filter returned the wrong directory resources")
		}
	}
	ordered := []string{both.ID, emailOnly.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, "emails.value pr", 1, 100, 2, both.ID, emailOnly.ID)
		lookup(f, method, strings.ToUpper(scimUser)+":EMAILS.VALUE PR", 2, 1, 2, ordered[1])
		lookup(f, method, "emails.value pr", 1, 0, 2)
		lookup(f, method, "phoneNumbers.value pr and active eq true", 1, 100, 1, both.ID)
		lookup(f, method, "phoneNumbers.value pr and emails.value pr", 1, 100, 1, both.ID)
		lookup(f, method, "phoneNumbers.value pr and active eq false", 1, 100, 1, phoneOnly.ID)
		lookup(other, method, "emails.value pr", 1, 100, 1, outsider.ID)
	}
	for _, bad := range []string{
		`emails.value pr "extra"`, `emails.value pr and emails.value eq "a@scim.test"`,
		`phoneNumbers.value pr and phoneNumbers.value pr`, scimGroup + `:emails.value pr`, `phoneNumbers.value pr or active eq true`,
	} {
		response := f.request(t, http.MethodGet, "Users?"+url.Values{"filter": {bad}}.Encode(), "", "", http.StatusBadRequest)
		if !strings.Contains(response.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("invalid contact presence filter did not return invalidFilter")
		}
	}
	userPath := "Users/" + both.ID
	f.request(t, http.MethodPatch, userPath, scimPatch(map[string]any{"op": "remove", "path": "phoneNumbers"}), `W/"999"`, http.StatusPreconditionFailed)
	updated := scimResource(t, f.request(t, http.MethodPatch, userPath,
		scimPatch(map[string]any{"op": "remove", "path": "phoneNumbers"}), both.Meta.Version, http.StatusOK))
	if updated.Meta.Version == both.Meta.Version {
		t.Fatal("removing the phone profile did not advance the resource version")
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, "phoneNumbers.value pr", 1, 100, 1, phoneOnly.ID)
		lookup(f, method, "phoneNumbers.value pr and emails.value pr", 1, 100, 0)
		lookup(f, method, "emails.value pr", 1, 100, 2, both.ID, emailOnly.ID)
	}
	request := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?"+url.Values{"filter": {"emails.value pr"}}.Encode(), nil)
	request.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, request)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("contact presence lookup accepted another directory token")
	}
	f.store.Close()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		path, body := "Users?"+url.Values{"filter": {"emails.value pr"}}.Encode(), ""
		if method == http.MethodPost {
			path, body = "Users/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"emails.value pr"}`
		}
		response := f.request(t, method, path, body, "", http.StatusServiceUnavailable)
		if strings.Contains(response.Body.String(), both.ID) {
			t.Fatal("contact presence lookup exposed resources after storage failure")
		}
	}
}
