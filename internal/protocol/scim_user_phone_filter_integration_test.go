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

func TestSCIMUserPhoneLookupTracksDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other phone directory"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(dir scimFixture, name string, phones []map[string]string) scimTestResource {
		t.Helper()
		body, err := json.Marshal(map[string]any{"externalId": name, "userName": name + "@scim.test", "active": true, "phoneNumbers": phones})
		if err != nil {
			t.Fatal(err)
		}
		return scimResource(t, dir.request(t, http.MethodPost, "Users", string(body), "", http.StatusCreated))
	}
	alice := create(f, "phone-alice", []map[string]string{{"value": "tel:+1-202-555-0100", "type": "work"}, {"value": "TEL:+1-202-555-0100", "type": "home"}})
	bob := create(f, "phone-bob", []map[string]string{{"value": "tel:+1-202-555-0100", "type": "work"}})
	outsider := create(other, "phone-outsider", []map[string]string{{"value": "tel:+1-202-555-0100", "type": "work"}})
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
			t.Fatal("phone-filtered page has incorrect totals or pagination")
		}
		got := make([]string, 0, len(page.Resources))
		for _, user := range page.Resources {
			var id string
			if err := json.Unmarshal(user["id"], &id); err != nil || len(user) != 3 || user["meta"] == nil {
				t.Fatal("phone-filtered projection returned unexpected attributes")
			}
			got = append(got, id)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatal("phone-filtered users differ from current directory profiles")
		}
	}
	filter := `PhOnEnUmBeRs.VaLuE EQ "TEL:+1-202-555-0100"`
	ordered := []string{alice.ID, bob.ID}
	slices.Sort(ordered)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, scimUser+":"+filter, 2, 1, 2, ordered[1])
		lookup(f, method, filter, 1, 0, 2)
		lookup(f, method, `phoneNumbers.value eq "tel:+1-202-555-0100" and active eq true`, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, `phoneNumbers.value eq "+1 202 555 0100"`, 1, 100, 0)
		lookup(other, method, filter, 1, 100, 1, outsider.ID)
	}
	unicodePhone := create(f, "phone-unicode", []map[string]string{
		{"value": "Σ123", "type": "work"}, {"value": "K456", "type": "work"}, {"value": "ΣΣ789", "type": "mobile"},
	})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, `phoneNumbers.value eq "ς123"`, 1, 100, 1, unicodePhone.ID)
		lookup(f, method, `phoneNumbers.value eq "k456"`, 1, 100, 1, unicodePhone.ID)
		lookup(f, method, `phoneNumbers.value eq "σς789"`, 1, 100, 1, unicodePhone.ID)
		lookup(f, method, `phoneNumbers.value eq "σ1234"`, 1, 100, 0)
	}
	foreignToken := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/Users?filter="+url.QueryEscape(filter), nil)
	foreignToken.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, foreignToken)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("phone lookup accepted a different directory's token")
	}
	for _, bad := range []string{`phoneNumbers.value eq ""`, `phoneNumbers.value eq null`, `phoneNumbers.value ne "123"`,
		`phoneNumbers.value eq "123" or id eq "x"`, `phoneNumbers.value eq "\u0000"`,
		`phoneNumbers.value eq "` + strings.Repeat("1", 257) + `"`, scimGroup + `:phoneNumbers.value eq "123"`} {
		res := f.request(t, http.MethodGet, "Users?filter="+url.QueryEscape(bad), "", "", http.StatusBadRequest)
		if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal("unsupported phone filter did not return invalidFilter")
		}
	}
	f.request(t, http.MethodGet, "Groups?filter="+url.QueryEscape(filter), "", "", http.StatusBadRequest)
	path := "Users/" + alice.ID
	inactive := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}), alice.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 2, alice.ID, bob.ID)
		lookup(f, method, `phoneNumbers.value eq "tel:+1-202-555-0100" and active eq false`, 1, 100, 1, alice.ID)
	}
	updated := scimResource(t, f.request(t, http.MethodPatch, path,
		scimPatch(map[string]any{"op": "replace", "path": "phoneNumbers", "value": []map[string]string{{"value": "+44 20 7946 0958", "type": "work"}}}), inactive.Meta.Version, http.StatusOK))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		lookup(f, method, filter, 1, 100, 1, bob.ID)
		lookup(f, method, `phoneNumbers.value eq "+44 20 7946 0958"`, 1, 100, 1, alice.ID)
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
		if strings.Contains(res.Body.String(), "+1-202-555-0100") || !strings.Contains(res.Body.String(), `"status":"503"`) {
			t.Fatal("database failure returned profile data or an invalid SCIM error")
		}
	}
}
