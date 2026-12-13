package protocol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMGroupMemberReferencesFollowAndRoundTrip(t *testing.T) {
	f := newSCIMFixture(t)
	const issuer = "https://identity.example.test"
	var mux http.ServeMux
	(HTTP{Enterprise: f.service, Issuer: issuer}).Register(&mux)
	f.handler = &mux
	alice, bob := f.user(t, "reference-alice", true), f.user(t, "reference-bob", true)
	group := scimResource(t, f.request(t, http.MethodPost, "Groups", `{"externalId":"references","displayName":"References","members":[{"value":"`+alice.ID+`","$ref":"Users/`+alice.ID+`"}]}`, "", http.StatusCreated))
	path := "Groups/" + group.ID
	reference := "/scim/v2/" + f.directory.ID + "/Users/" + alice.ID
	response := f.request(t, http.MethodGet, path, "", "", http.StatusOK)
	var resource map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &resource); err != nil {
		t.Fatal(err)
	}
	members, ok := resource["members"].([]any)
	if !ok || len(members) != 1 {
		t.Fatal("group did not return its directory member")
	}
	member, ok := members[0].(map[string]any)
	if !ok || member["value"] != alice.ID || member["type"] != "User" || member["$ref"] != reference {
		t.Fatal("group member did not identify the directory User resource")
	}
	if found := scimResource(t, f.request(t, http.MethodGet, strings.TrimPrefix(reference, "/scim/v2/"+f.directory.ID+"/"), "", "", http.StatusOK)); found.ID != alice.ID {
		t.Fatal("group member reference did not resolve to the same user")
	}
	selected := f.request(t, http.MethodGet, path+"?"+url.Values{"attributes": {"members.$ref"}}.Encode(), "", "", http.StatusOK)
	var projected map[string]json.RawMessage
	if err := json.Unmarshal(selected.Body.Bytes(), &projected); err != nil || len(projected) != 3 ||
		string(projected["members"]) != `[{"$ref":"`+reference+`"}]` || selected.Header().Get("ETag") != group.Meta.Version {
		t.Fatal("reference projection returned other fields or lost the resource version")
	}
	withoutRef := f.request(t, http.MethodGet, path+"?"+url.Values{"excludedAttributes": {"members.$ref"}}.Encode(), "", "", http.StatusOK)
	if strings.Contains(withoutRef.Body.String(), `"$ref"`) || !strings.Contains(withoutRef.Body.String(), alice.ID) || withoutRef.Header().Get("ETag") != group.Meta.Version {
		t.Fatal("reference exclusion changed other member fields or the version")
	}
	other, err := f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other reference directory"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, reference, nil)
	req.Header.Set("Authorization", "Bearer "+other.Token.Value())
	denied := httptest.NewRecorder()
	f.handler.ServeHTTP(denied, req)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("member reference accepted a foreign directory token")
	}
	encode := func() string {
		t.Helper()
		body, err := json.Marshal(resource)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	member["$ref"] = "/scim/v2/" + other.ID + "/Users/" + alice.ID
	resource["displayName"] = "Must not commit"
	f.request(t, http.MethodPut, path, encode(), group.Meta.Version, http.StatusBadRequest)
	if current := f.request(t, http.MethodGet, path, "", "", http.StatusOK); current.Header().Get("ETag") != group.Meta.Version {
		t.Fatal("a conflicting reference changed the group")
	}
	member["$ref"] = issuer + reference
	resource["displayName"] = "Updated"
	updated := f.request(t, http.MethodPut, path, encode(), group.Meta.Version, http.StatusOK)
	if updated.Header().Get("ETag") == group.Meta.Version || !strings.Contains(updated.Body.String(), `"$ref":"`+reference+`"`) {
		t.Fatal("full PUT did not accept a matching reference or return the canonical reference")
	}
	version := updated.Header().Get("ETag")
	add := func(ref string) string {
		return scimPatch(map[string]any{"op": "add", "path": "members", "value": map[string]string{"value": bob.ID, "$ref": ref}})
	}
	f.request(t, http.MethodPatch, path, add(reference), version, http.StatusBadRequest)
	if current := f.request(t, http.MethodGet, path, "", "", http.StatusOK); current.Header().Get("ETag") != version {
		t.Fatal("a conflicting PATCH reference changed the group")
	}
	bobRef := "/scim/v2/" + f.directory.ID + "/Users/" + bob.ID
	added := f.request(t, http.MethodPatch, path, add("./Users/"+bob.ID), version, http.StatusOK)
	if added.Header().Get("ETag") == version || !strings.Contains(added.Body.String(), `"$ref":"`+bobRef+`"`) {
		t.Fatal("PATCH did not accept and return the matching member reference")
	}
}

func TestSCIMRejectsDuplicateMemberFieldsBeforeApplyingChanges(t *testing.T) {
	f := newSCIMFixture(t)
	alice, bob := f.user(t, "primary", true), f.user(t, "secondary", true)
	group := scimResource(t, f.request(t, "POST", "Groups", `{"externalId":"original","displayName":"Original","members":[{"Value":"`+alice.ID+`","TYPE":"User"}]}`, "", 201))
	path := "Groups/" + group.ID
	for _, member := range []string{
		`{"value":"` + alice.ID + `","Value":"` + bob.ID + `"}`,
		`{"value":"` + alice.ID + `","value":"` + bob.ID + `"}`,
		`{"value":"` + bob.ID + `","type":"Group","TYPE":"User"}`,
		`{"value":"` + bob.ID + `","$ref":"Users/` + alice.ID + `","$\u0072ef":"Users/` + bob.ID + `"}`,
	} {
		for _, tc := range []struct{ method, path, body, version string }{
			{"POST", "Groups", `{"externalId":"blocked","displayName":"Blocked","members":[` + member + `]}`, ""},
			{"PUT", path, `{"externalId":"original","displayName":"Changed","members":[` + member + `]}`, group.Meta.Version},
			{"PATCH", path, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"members","value":[` + member + `]}]}`, group.Meta.Version},
		} {
			res := f.request(t, tc.method, tc.path, tc.body, tc.version, http.StatusBadRequest)
			if !strings.Contains(res.Body.String(), `"scimType":"invalidSyntax"`) {
				t.Fatal("duplicate member field did not return invalidSyntax")
			}
		}
	}
	current := scimResource(t, f.request(t, "GET", path, "", "", 200))
	if current.Meta != group.Meta || current.DisplayName != group.DisplayName || len(current.Members) != 1 || current.Members[0].Value != alice.ID {
		t.Fatal("duplicate member field changed resource data or version")
	}
	list := f.request(t, "GET", "Groups", "", "", 200)
	if !strings.Contains(list.Body.String(), `"totalResults":1`) {
		t.Fatal("duplicate member field created a group")
	}
}

func TestSCIMMemberReferenceResolution(t *testing.T) {
	const directory, user, issuer = "dir_test", "usr_test", "https://identity.example.test"
	for _, tc := range []struct {
		reference string
		valid     bool
	}{
		{"", true},
		{"Users/" + user, true},
		{"./Users/" + user, true},
		{"../" + directory + "/Users/" + user, true},
		{"/scim/v2/" + directory + "/Users/" + user, true},
		{issuer + "/scim/v2/" + directory + "/Users/" + user, true},
		{"Users/usr_other", false},
		{"/scim/v2/dir_other/Users/" + user, false},
		{"//identity.example.test/scim/v2/" + directory + "/Users/" + user, false},
		{"https://other.example.test/scim/v2/" + directory + "/Users/" + user, false},
		{"Users/" + user + "?attributes=id", false},
		{"Users/" + user + "#fragment", false},
	} {
		t.Run(tc.reference, func(t *testing.T) {
			if got := scimMemberReferenceMatches(tc.reference, directory, user, issuer); got != tc.valid {
				t.Fatalf("reference validity = %t, want %t", got, tc.valid)
			}
		})
	}
}

func TestSCIMDiscoveryDeclaresGroupMemberReferences(t *testing.T) {
	f := newSCIMFixture(t)
	response := f.request(t, http.MethodGet, "Schemas/"+scimGroup, "", "", http.StatusOK)
	var schema struct {
		Attributes []struct {
			Name, Type, Mutability string
			MultiValued            bool
			SubAttributes          []struct {
				Name, Type, Mutability string
				CaseExact              bool
				ReferenceTypes         []string
				CanonicalValues        []string
			}
		}
	}
	if err := json.Unmarshal(response.Body.Bytes(), &schema); err != nil {
		t.Fatal(err)
	}
	for _, attribute := range schema.Attributes {
		if attribute.Name != "members" {
			continue
		}
		if attribute.Type != "complex" || attribute.Mutability != "readWrite" || !attribute.MultiValued {
			t.Fatal("members is not declared as a writable complex array")
		}
		fields := map[string]string{"value": "string", "$ref": "reference", "type": "string"}
		for _, field := range attribute.SubAttributes {
			if fields[field.Name] != field.Type || field.Mutability != "immutable" {
				t.Fatal("invalid group member subattribute")
			}
			if field.Name == "value" && !field.CaseExact || field.Name == "$ref" && (len(field.ReferenceTypes) != 1 || field.ReferenceTypes[0] != "User") ||
				field.Name == "type" && (len(field.CanonicalValues) != 1 || field.CanonicalValues[0] != "User") {
				t.Fatal("group member schema does not describe its supported reference")
			}
			delete(fields, field.Name)
		}
		if len(fields) != 0 {
			t.Fatal("the Group schema omitted a supported member field")
		}
		return
	}
	t.Fatal("the Group schema omitted members")
}
