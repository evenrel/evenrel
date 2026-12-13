package protocol

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMPhoneProfileSupportsVersionedLifecycle(t *testing.T) {
	f := newSCIMFixture(t)
	type phone struct {
		Value   string `json:"value"`
		Type    string `json:"type"`
		Display string `json:"display"`
		Primary bool   `json:"primary"`
	}
	type resource struct {
		ID           string  `json:"id"`
		UserName     string  `json:"userName"`
		DisplayName  string  `json:"displayName"`
		PhoneNumbers []phone `json:"phoneNumbers"`
		Meta         struct{ Version, LastModified string }
	}
	decode := func(data []byte) resource {
		t.Helper()
		var user resource
		if err := json.Unmarshal(data, &user); err != nil || user.ID == "" || user.Meta.Version == "" || user.UserName != "phone@scim.test" {
			t.Fatal("invalid directory user response")
		}
		return user
	}
	created := decode(f.request(t, http.MethodPost, "Users", `{
		"externalId":"phone-profile", "userName":"phone@scim.test", "displayName":"Worker",
		"phoneNumbers":[{"value":"tel:+1-201-555-0123","type":"Work","display":"Office","primary":true}]
	}`, "", http.StatusCreated).Body.Bytes())
	path := "Users/" + created.ID
	work := phone{Value: "tel:+1-201-555-0123", Type: "work", Display: "Office", Primary: true}
	if !slices.Equal(created.PhoneNumbers, []phone{work}) {
		t.Fatal("creation did not preserve the phone profile")
	}
	var page struct{ Resources []resource }
	if err := json.Unmarshal(f.request(t, http.MethodGet, "Users", "", "", http.StatusOK).Body.Bytes(), &page); err != nil ||
		len(page.Resources) != 1 || !slices.Equal(page.Resources[0].PhoneNumbers, created.PhoneNumbers) {
		t.Fatal("listing did not return the phone profile")
	}
	addMobile := map[string]any{"op": "add", "path": "phoneNumbers", "value": map[string]any{
		"value": "+1 202 555 0180", "type": "mobile", "primary": true,
	}}
	updated := decode(f.request(t, http.MethodPatch, path, scimPatch(
		map[string]any{"op": "replace", "path": `PhoneNumbers[TYPE EQ "WORK"].value`, "value": "tel:+1-201-555-0199"},
		addMobile,
	), created.Meta.Version, http.StatusOK).Body.Bytes())
	work.Value, work.Primary = "tel:+1-201-555-0199", false
	mobile := phone{Value: "+1 202 555 0180", Type: "mobile", Primary: true}
	if updated.Meta.Version == created.Meta.Version || !slices.Equal(updated.PhoneNumbers, []phone{work, mobile}) {
		t.Fatal("PATCH did not update the numbers and switch the primary")
	}
	repeated := decode(f.request(t, http.MethodPatch, path, scimPatch(addMobile), updated.Meta.Version, http.StatusOK).Body.Bytes())
	if repeated.Meta != updated.Meta {
		t.Fatal("repeating an existing number changed the version or modification time")
	}
	f.request(t, http.MethodPatch, path, scimPatch(addMobile), created.Meta.Version, http.StatusPreconditionFailed)
	tooMany := make([]any, 17)
	for i := range tooMany {
		tooMany[i] = map[string]any{"value": strconv.Itoa(i)}
	}
	for _, invalid := range []any{
		[]any{map[string]any{"value": "not a number"}},
		[]any{map[string]any{"value": "123", "unexpected": true}},
		[]any{map[string]any{"value": "123", "primary": true}, map[string]any{"value": "456", "primary": true}},
		[]any{map[string]any{"value": "123", "type": "work"}, map[string]any{"value": "123", "type": "WORK"}},
		[]any{map[string]any{"value": "Σ123", "type": "work"}, map[string]any{"value": "ς123", "type": "work"}},
		tooMany,
	} {
		f.request(t, http.MethodPatch, path, scimPatch(
			map[string]any{"op": "replace", "path": "displayName", "value": "Should roll back"},
			map[string]any{"op": "replace", "path": "phoneNumbers", "value": invalid},
		), updated.Meta.Version, http.StatusBadRequest)
	}
	current := decode(f.request(t, http.MethodGet, path, "", "", http.StatusOK).Body.Bytes())
	if current.Meta != updated.Meta || current.DisplayName != "Worker" || !slices.Equal(current.PhoneNumbers, []phone{work, mobile}) {
		t.Fatal("rejected PATCH changed the user")
	}
	f.request(t, http.MethodPatch, path, scimPatch(map[string]any{
		"op": "replace", "path": `phoneNumbers[type eq "missing"].value`, "value": "123",
	}), updated.Meta.Version, http.StatusBadRequest)
	projected := f.request(t, http.MethodGet, path+"?attributes="+url.QueryEscape("phoneNumbers.type,meta.version"), "", "", http.StatusOK)
	if strings.Contains(projected.Body.String(), "+1") || !strings.Contains(projected.Body.String(), `"phoneNumbers":[{"type":"work"},{"type":"mobile"}]`) {
		t.Fatal("phone subattribute projection returned the wrong fields")
	}
	excluded := f.request(t, http.MethodGet, path+"?excludedAttributes="+url.QueryEscape("phoneNumbers.value"), "", "", http.StatusOK)
	if strings.Contains(excluded.Body.String(), "+1") || !strings.Contains(excluded.Body.String(), `"phoneNumbers"`) {
		t.Fatal("phone value exclusion returned private numbers or omitted the remaining fields")
	}
	removed := decode(f.request(t, http.MethodPatch, path, scimPatch(map[string]any{
		"op": "remove", "path": `phoneNumbers[type eq "mobile"]`,
	}), updated.Meta.Version, http.StatusOK).Body.Bytes())
	if removed.Meta.Version == updated.Meta.Version || !slices.Equal(removed.PhoneNumbers, []phone{work}) {
		t.Fatal("type-based removal did not update the phone profile")
	}
	cleared := decode(f.request(t, http.MethodPut, path, `{"externalId":"phone-profile","userName":"phone@scim.test"}`, removed.Meta.Version, http.StatusOK).Body.Bytes())
	if len(cleared.PhoneNumbers) != 0 {
		t.Fatal("PUT without phoneNumbers retained the profile")
	}
	reassigned := decode(f.request(t, http.MethodPatch, path, scimPatch(addMobile), cleared.Meta.Version, http.StatusOK).Body.Bytes())
	f.request(t, http.MethodDelete, path, "", reassigned.Meta.Version, http.StatusNoContent)
	f.request(t, http.MethodGet, path, "", "", http.StatusNotFound)
	var empty bool
	if err := f.store.Pool.QueryRow(t.Context(), `SELECT scim_phone_numbers='[]'::jsonb FROM directory_users WHERE id=$1`, created.ID).Scan(&empty); err != nil || !empty {
		t.Fatal("tombstone retained phone numbers")
	}
}

func TestSCIMPhoneProfileIsDirectoryScoped(t *testing.T) {
	f := newSCIMRightsFixture(t)
	user := f.provision(t, "Users", map[string]any{
		"externalId": "phone-scope", "userName": "phone-scope@example.test",
		"phoneNumbers": []map[string]any{{"value": "+1 201 555 0123", "type": "work"}},
	})
	f.stepUp(t, "directories.create", map[string]any{
		"operation": "directories.create", "space_id": f.spaceID, "name": "Other", "sso_connection_id": nil, "sso_identity_claim": nil,
	})
	other := employeeLifecycleData[enterprise.Directory](t, f.client.send(t, http.MethodPost, f.spacePath()+"/directories", f.admin.AccessToken, "application/json", "", map[string]string{"name": "Other"}))
	path := "/scim/v2/" + other.ID + "/Users/" + user.ID
	f.client.send(t, http.MethodGet, path, other.Token.Value(), "", "", nil).requireStatus(t, http.StatusNotFound)
	f.client.send(t, http.MethodPatch, path, other.Token.Value(), "application/scim+json", user.Meta.Version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "remove", "path": "phoneNumbers"}},
	}).requireStatus(t, http.StatusNotFound)
	current := f.client.send(t, http.MethodGet, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "", "", nil)
	current.requireStatus(t, http.StatusOK)
	if !strings.Contains(string(current.body), "+1 201 555 0123") {
		t.Fatal("foreign directory request changed the phone profile")
	}
	own := f.client.send(t, http.MethodPatch, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "application/scim+json", user.Meta.Version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "add", "path": "phoneNumbers", "value": map[string]string{"value": "+1 202 555 0180", "type": "mobile"}}},
	})
	own.requireStatus(t, http.StatusOK)
	audit := f.client.send(t, http.MethodGet, f.spacePath()+"/audit-logs?action=scim.user.update", f.admin.AccessToken, "", "", nil)
	audit.requireStatus(t, http.StatusOK)
	if strings.Contains(string(audit.body), "+1 201 555 0123") || strings.Contains(string(audit.body), "+1 202 555 0180") {
		t.Fatal("SCIM audit exposed a phone number")
	}
}

func TestSCIMPhonePatchAuditFailureRollsBack(t *testing.T) {
	f := newSCIMFixture(t)
	user := f.user(t, "phone-audit", true)
	if _, err := f.store.Pool.Exec(f.ctx, `CREATE FUNCTION reject_phone_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action='scim.user.update' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER reject_phone_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_phone_audit()`); err != nil {
		t.Fatal(err)
	}
	path := "Users/" + user.ID
	patch := scimPatch(map[string]any{"op": "add", "path": "phoneNumbers", "value": map[string]string{"value": "+1 202 555 0180", "type": "work"}})
	f.request(t, http.MethodPatch, path, patch, user.Meta.Version, http.StatusServiceUnavailable)
	current := f.request(t, http.MethodGet, path, "", "", http.StatusOK)
	if current.Header().Get("ETag") != user.Meta.Version || strings.Contains(current.Body.String(), "+1 202 555 0180") {
		t.Fatal("audit failure retained the phone or advanced the version")
	}
	if _, err := f.store.Pool.Exec(f.ctx, `ALTER TABLE audit_logs DISABLE TRIGGER reject_phone_audit`); err != nil {
		t.Fatal(err)
	}
	retried := f.request(t, http.MethodPatch, path, patch, user.Meta.Version, http.StatusOK)
	if retried.Header().Get("ETag") == user.Meta.Version || !strings.Contains(retried.Body.String(), "+1 202 555 0180") {
		t.Fatal("phone update could not be retried after audit recovery")
	}
}

func TestSCIMDiscoveryDeclaresPhoneProfileAttributes(t *testing.T) {
	f := newSCIMFixture(t)
	response := f.request(t, http.MethodGet, "Schemas/"+scimUser, "", "", http.StatusOK)
	type attribute struct {
		Name, Type      string
		MultiValued     bool
		CanonicalValues []string
		SubAttributes   []attribute
	}
	var schema struct{ Attributes []attribute }
	if err := json.Unmarshal(response.Body.Bytes(), &schema); err != nil {
		t.Fatal(err)
	}
	for _, field := range schema.Attributes {
		if field.Name != "phoneNumbers" || field.Type != "complex" || !field.MultiValued {
			continue
		}
		var fields []string
		for _, sub := range field.SubAttributes {
			fields = append(fields, sub.Name+":"+sub.Type)
			if sub.Name == "type" && !slices.Equal(sub.CanonicalValues, []string{"work", "home", "mobile", "fax", "pager", "other"}) {
				t.Fatal("phone type discovery omitted standard values")
			}
		}
		if slices.Equal(fields, []string{"value:string", "type:string", "display:string", "primary:boolean"}) {
			return
		}
	}
	t.Fatal("schema omitted phone number profile attributes")
}

func TestSCIMPhonePatchReplacesFilteredObject(t *testing.T) {
	f := newSCIMFixture(t)
	type resource struct {
		ID           string
		DisplayName  string
		PhoneNumbers []enterprise.SCIMPhoneNumber
		Meta         struct{ Version, LastModified string }
	}
	decode := func(data []byte) resource {
		t.Helper()
		var user resource
		if err := json.Unmarshal(data, &user); err != nil || user.ID == "" || user.Meta.Version == "" {
			t.Fatal("invalid directory user")
		}
		return user
	}
	created := decode(f.request(t, http.MethodPost, "Users", `{"externalId":"filtered-phone","userName":"filtered-phone@scim.test","displayName":"Worker",
		"phoneNumbers":[{"value":"+1 201 555 0123","type":"work","display":"Office"},{"value":"+1 202 555 0180","type":"mobile","primary":true}]}`,
		"", http.StatusCreated).Body.Bytes())
	path := "Users/" + created.ID
	replace := map[string]any{"op": "replace", "path": `PhoneNumbers[type eq "WORK"]`, "value": map[string]any{"display": "New office", "primary": true}}
	updated := decode(f.request(t, http.MethodPatch, path, scimPatch(replace), created.Meta.Version, http.StatusOK).Body.Bytes())
	want := []enterprise.SCIMPhoneNumber{{Value: "+1 201 555 0123", Type: "work", Display: "New office", Primary: true}, {Value: "+1 202 555 0180", Type: "mobile"}}
	if updated.Meta.Version == created.Meta.Version || !slices.Equal(updated.PhoneNumbers, want) {
		t.Fatal("filtered phone replacement did not preserve omitted fields and switch the primary")
	}
	repeated := decode(f.request(t, http.MethodPatch, path, scimPatch(replace), updated.Meta.Version, http.StatusOK).Body.Bytes())
	if repeated.Meta != updated.Meta || !slices.Equal(repeated.PhoneNumbers, want) {
		t.Fatal("repeating an unchanged phone replacement modified the resource")
	}
	f.request(t, http.MethodPatch, path, scimPatch(replace), created.Meta.Version, http.StatusPreconditionFailed)
	missing := f.request(t, http.MethodPatch, path, scimPatch(map[string]any{"op": "replace", "path": `phoneNumbers[type eq "missing"]`, "value": map[string]any{"display": "Missing"}}), updated.Meta.Version, http.StatusBadRequest)
	var problem struct{ SCIMType string }
	if err := json.Unmarshal(missing.Body.Bytes(), &problem); err != nil || problem.SCIMType != "noTarget" {
		t.Fatal("missing phone number did not return noTarget")
	}
	for _, bad := range []any{nil, map[string]any{}, map[string]any{"value": "invalid"}, map[string]any{"unknown": "x"}, map[string]any{"primary": "true"}} {
		f.request(t, http.MethodPatch, path, scimPatch(
			map[string]any{"op": "replace", "path": "displayName", "value": "Should roll back"},
			map[string]any{"op": "replace", "path": `phoneNumbers[type eq "work"]`, "value": bad},
		), updated.Meta.Version, http.StatusBadRequest)
	}
	current := decode(f.request(t, http.MethodGet, path, "", "", http.StatusOK).Body.Bytes())
	if current.Meta != updated.Meta || current.DisplayName != "Worker" || !slices.Equal(current.PhoneNumbers, want) {
		t.Fatal("rejected filtered replacement changed the user")
	}
}

func TestSCIMPhoneFilteredObjectReplacementHandlesMultipleMatches(t *testing.T) {
	f := newSCIMFixture(t)
	created := scimResource(t, f.request(t, http.MethodPost, "Users", `{"externalId":"multi-phone","userName":"multi-phone@scim.test",
		"phoneNumbers":[{"value":"123","type":"work"},{"value":"456","type":"work"}]}`, "", http.StatusCreated))
	path := "Users/" + created.ID
	updated := f.request(t, http.MethodPatch, path, scimPatch(map[string]any{
		"op": "replace", "path": `phoneNumbers[type eq "work"]`, "value": map[string]any{"display": "Office"},
	}), created.Meta.Version, http.StatusOK)
	version := updated.Header().Get("ETag")
	var user struct{ PhoneNumbers []enterprise.SCIMPhoneNumber }
	if err := json.Unmarshal(updated.Body.Bytes(), &user); err != nil || len(user.PhoneNumbers) != 2 || user.PhoneNumbers[0].Display != "Office" || user.PhoneNumbers[1].Display != "Office" {
		t.Fatal("replacement did not apply to every matching number")
	}
	f.request(t, http.MethodPatch, path, scimPatch(map[string]any{
		"op": "replace", "path": `phoneNumbers[type eq "work"]`, "value": map[string]any{"primary": true},
	}), version, http.StatusBadRequest)
	current := f.request(t, http.MethodGet, path, "", "", http.StatusOK)
	if current.Header().Get("ETag") != version || !bytes.Equal(current.Body.Bytes(), updated.Body.Bytes()) {
		t.Fatal("ambiguous primary replacement changed the user")
	}
}
