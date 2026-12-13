package protocol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMResourceIDLookupSupportsVersionedDirectoryLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other directory"})
	if err != nil {
		t.Fatal(err)
	}
	for _, collection := range []string{"Users", "Groups"} {
		t.Run(collection, func(t *testing.T) {
			create := func(dir scimFixture, label string) scimTestResource {
				t.Helper()
				body := map[string]any{"externalId": label, "displayName": label}
				if collection == "Users" {
					body["userName"] = label + "@scim.test"
					body["active"] = false
				}
				encoded, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				return scimResource(t, dir.request(t, http.MethodPost, collection, string(encoded), "", http.StatusCreated))
			}
			// The first group is the Space root; keep it in the other directory.
			foreign, local := create(other, "foreign-"+collection), create(f, "local-"+collection)
			lookup := func(dir scimFixture, method, filter string, start, count int, total, items int) []scimTestResource {
				t.Helper()
				var response *httptest.ResponseRecorder
				if method == http.MethodGet {
					params := url.Values{"filter": {filter}, "startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}}
					response = dir.request(t, method, collection+"?"+params.Encode(), "", "", http.StatusOK)
				} else {
					body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter, "startIndex": start, "count": count, "attributes": []string{"id", "meta.version"}})
					if err != nil {
						t.Fatal(err)
					}
					response = dir.request(t, method, collection+"/.search", string(body), "", http.StatusOK)
				}
				var result struct {
					Total     int                `json:"totalResults"`
					Items     int                `json:"itemsPerPage"`
					Start     int                `json:"startIndex"`
					Resources []scimTestResource `json:"Resources"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Total != total || result.Items != items || result.Start != start || result.Resources == nil || len(result.Resources) != items {
					t.Fatalf("%s %s ID lookup returned an incorrect page", method, collection)
				}
				return result.Resources
			}
			expression := `Id EQ "\u0064` + local.ID[1:] + `"`
			schema := scimUser
			otherSchema := scimGroup
			if collection == "Groups" {
				schema = scimGroup
				otherSchema = scimUser
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				rows := lookup(f, method, expression, 1, 1, 1, 1)
				if rows[0].ID != local.ID || rows[0].Meta.Version != local.Meta.Version {
					t.Fatal("lookup changed the ID or resource version")
				}
				lookup(f, method, expression, 1, 0, 1, 0)
				lookup(f, method, expression, 2, 1, 1, 0)
				lookup(f, method, `id eq "`+foreign.ID+`"`, 1, 1, 0, 0)
				lookup(other, method, expression, 1, 1, 0, 0)
				lookup(f, method, schema+":"+expression, 1, 1, 1, 1)
				lookup(other, method, schema+":"+expression, 1, 1, 0, 0)
				lookup(f, method, `id eq "`+strings.ToUpper(local.ID)+`"`, 1, 1, 0, 0)
				lookup(f, method, `id eq " `+local.ID+`"`, 1, 1, 0, 0)
				wrong := otherSchema + ":" + expression
				var invalid *httptest.ResponseRecorder
				if method == http.MethodGet {
					invalid = f.request(t, method, collection+"?"+url.Values{"filter": {wrong}}.Encode(), "", "", http.StatusBadRequest)
				} else {
					body, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": wrong})
					if err != nil {
						t.Fatal(err)
					}
					invalid = f.request(t, method, collection+"/.search", string(body), "", http.StatusBadRequest)
				}
				if !strings.Contains(invalid.Body.String(), `"scimType":"invalidFilter"`) {
					t.Fatal("wrong resource schema did not return invalidFilter")
				}
			}
			for _, invalid := range []string{`id eq ""`, `id eq null`, `id ne "x"`, `id eq "x" or id eq "y"`, `id eq "\u0000"`, `id eq "` + strings.Repeat("x", 513) + `"`} {
				res := f.request(t, http.MethodGet, collection+"?filter="+url.QueryEscape(invalid), "", "", http.StatusBadRequest)
				if !strings.Contains(res.Body.String(), `"scimType":"invalidFilter"`) {
					t.Fatal("invalid ID filter did not return invalidFilter")
				}
			}
			req := httptest.NewRequest(http.MethodGet, "/scim/v2/"+other.directory.ID+"/"+collection+"?filter="+url.QueryEscape(expression), nil)
			req.Header.Set("Authorization", "Bearer "+f.directory.Token.Value())
			res := httptest.NewRecorder()
			f.handler.ServeHTTP(res, req)
			if res.Code != http.StatusUnauthorized {
				t.Fatal("ID lookup accepted a different directory's token")
			}
			path := collection + "/" + local.ID
			patch := scimPatch(map[string]any{"op": "replace", "path": "displayName", "value": "Updated"})
			f.request(t, http.MethodPatch, path, patch, `W/"999"`, http.StatusPreconditionFailed)
			updated := scimResource(t, f.request(t, http.MethodPatch, path, patch, local.Meta.Version, http.StatusOK))
			rows := lookup(f, http.MethodPost, expression, 1, 1, 1, 1)
			if updated.Meta.Version == local.Meta.Version || rows[0].Meta.Version != updated.Meta.Version {
				t.Fatal("lookup did not return the updated resource version")
			}
			f.request(t, http.MethodDelete, path, "", updated.Meta.Version, http.StatusNoContent)
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				lookup(f, method, expression, 1, 1, 0, 0)
				lookup(other, method, `id eq "`+foreign.ID+`"`, 1, 1, 1, 1)
			}
		})
	}
}

func TestSCIMResourceIDLookupFailsClosedWhenDatabaseUnavailable(t *testing.T) {
	f := newSCIMFixture(t)
	user := f.user(t, "outage", true)
	f.store.Close()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var path, body string
		filter := `id eq "` + user.ID + `"`
		if method == http.MethodGet {
			path = "Users?filter=" + url.QueryEscape(filter)
		} else {
			path = "Users/.search"
			request, err := json.Marshal(map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter})
			if err != nil {
				t.Fatal(err)
			}
			body = string(request)
		}
		res := f.request(t, method, path, body, "", http.StatusServiceUnavailable)
		if strings.Contains(res.Body.String(), user.ID) || !strings.Contains(res.Body.String(), `"status":"503"`) {
			t.Fatal("database failure returned resource data or an invalid SCIM error")
		}
	}
}
