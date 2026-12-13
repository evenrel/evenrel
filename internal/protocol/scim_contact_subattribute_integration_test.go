package protocol

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMContactSubattributePatchIsAtomicAndVersioned(t *testing.T) {
	f := newSCIMFixture(t)
	type resource struct {
		ID           string
		DisplayName  string
		Emails       []enterprise.SCIMEmail
		PhoneNumbers []enterprise.SCIMPhoneNumber
		Meta         struct{ Version, LastModified string }
	}
	decode := func(data []byte) resource {
		t.Helper()
		var user resource
		if err := json.Unmarshal(data, &user); err != nil || user.ID == "" || user.Meta.Version == "" {
			t.Fatal("invalid SCIM user response")
		}
		return user
	}
	created := decode(f.request(t, http.MethodPost, "Users", `{
		"externalId":"contact-subattributes", "userName":"contact-subattributes@scim.test", "displayName":"Original",
		"emails":[{"value":"a@scim.test","type":"work"},{"value":"b@scim.test","type":"work"},
			{"value":"a@scim.test","type":"home","primary":true},{"value":"other@scim.test","type":"other"}],
		"phoneNumbers":[{"value":"111","type":"work"},{"value":"222","type":"work"},
			{"value":"111","type":"home","primary":true},{"value":"444","type":"mobile"}]
	}`, "", http.StatusCreated).Body.Bytes())
	path := "Users/" + created.ID
	patch := scimPatch(
		map[string]any{"op": "replace", "path": `emails[type eq "work"].display`, "value": "Office"},
		map[string]any{"op": "add", "path": scimUser + `:phoneNumbers[type eq "WORK"].display`, "value": "Desk"},
		map[string]any{"op": "replace", "path": `emails[type eq "other"].primary`, "value": true},
		map[string]any{"op": "replace", "path": `phoneNumbers[type eq "mobile"].primary`, "value": true},
	)
	f.request(t, http.MethodPatch, path, patch, `W/"999"`, http.StatusPreconditionFailed)
	updated := decode(f.request(t, http.MethodPatch, path, patch, created.Meta.Version, http.StatusOK).Body.Bytes())
	if updated.Meta.Version == created.Meta.Version || len(updated.Emails) != 4 || len(updated.PhoneNumbers) != 4 ||
		updated.Emails[0].Display != "Office" || updated.Emails[1].Display != "Office" ||
		updated.PhoneNumbers[0].Display != "Desk" || updated.PhoneNumbers[1].Display != "Desk" ||
		updated.Emails[2].Primary || !updated.Emails[3].Primary || updated.PhoneNumbers[2].Primary || !updated.PhoneNumbers[3].Primary {
		t.Fatal("selected contact subattributes did not update all matches and switch primary")
	}
	repeated := decode(f.request(t, http.MethodPatch, path, patch, updated.Meta.Version, http.StatusOK).Body.Bytes())
	if repeated.Meta != updated.Meta || !slices.Equal(repeated.Emails, updated.Emails) || !slices.Equal(repeated.PhoneNumbers, updated.PhoneNumbers) {
		t.Fatal("repeating a contact subattribute update changed the resource")
	}
	remove := scimPatch(
		map[string]any{"op": "remove", "path": `emails[type eq "work"].display`},
		map[string]any{"op": "remove", "path": `phoneNumbers[type eq "work"].display`},
		map[string]any{"op": "remove", "path": `emails[type eq "other"].primary`},
		map[string]any{"op": "remove", "path": `phoneNumbers[type eq "mobile"].primary`},
	)
	cleared := decode(f.request(t, http.MethodPatch, path, remove, updated.Meta.Version, http.StatusOK).Body.Bytes())
	if cleared.Meta.Version == updated.Meta.Version || cleared.Emails[0].Display != "" || cleared.Emails[1].Display != "" ||
		cleared.PhoneNumbers[0].Display != "" || cleared.PhoneNumbers[1].Display != "" || cleared.Emails[3].Primary || cleared.PhoneNumbers[3].Primary {
		t.Fatal("removing selected contact subattributes did not clear every match")
	}
	missingRemove := scimPatch(map[string]any{"op": "remove", "path": `emails[type eq "missing"].display`},
		map[string]any{"op": "remove", "path": `phoneNumbers[type eq "missing"].primary`})
	unchanged := decode(f.request(t, http.MethodPatch, path, missingRemove, cleared.Meta.Version, http.StatusOK).Body.Bytes())
	if unchanged.Meta != cleared.Meta {
		t.Fatal("removing a missing contact subattribute changed the resource")
	}
	for _, bad := range []map[string]any{
		{"op": "replace", "path": `emails[type eq "work"].primary`, "value": true},
		{"op": "replace", "path": `phoneNumbers[type eq "work"].primary`, "value": true},
		{"op": "replace", "path": `emails[type eq "other"].primary`, "value": "true"},
		{"op": "replace", "path": `phoneNumbers[type eq "missing"].display`, "value": "Missing"},
		{"op": "replace", "path": `emails[type eq "work"].unknown`, "value": "Unsupported"},
		{"op": "replace", "path": `emails[type eq "home"].type`, "value": "work"},
		{"op": "replace", "path": `phoneNumbers[type eq "home"].type`, "value": "work"},
	} {
		f.request(t, http.MethodPatch, path, scimPatch(
			map[string]any{"op": "replace", "path": "displayName", "value": "Must roll back"}, bad,
		), cleared.Meta.Version, http.StatusBadRequest)
	}
	missing := f.request(t, http.MethodPatch, path, scimPatch(map[string]any{
		"op": "replace", "path": `phoneNumbers[type eq "missing"].display`, "value": "Missing",
	}), cleared.Meta.Version, http.StatusBadRequest)
	var problem struct{ SCIMType string }
	if err := json.Unmarshal(missing.Body.Bytes(), &problem); err != nil || problem.SCIMType != "noTarget" {
		t.Fatal("missing contact subattribute did not return noTarget")
	}
	current := decode(f.request(t, http.MethodGet, path, "", "", http.StatusOK).Body.Bytes())
	if current.Meta != cleared.Meta || current.DisplayName != "Original" || !slices.Equal(current.Emails, cleared.Emails) || !slices.Equal(current.PhoneNumbers, cleared.PhoneNumbers) {
		t.Fatal("rejected contact subattribute PATCH changed the user")
	}
	renamed := decode(f.request(t, http.MethodPatch, path, scimPatch(
		map[string]any{"op": "replace", "path": `emails[type eq "other"].type`, "value": "Personal"},
		map[string]any{"op": "replace", "path": `phoneNumbers[type eq "mobile"].type`, "value": "Fax"},
	), current.Meta.Version, http.StatusOK).Body.Bytes())
	if renamed.Emails[3].Type != "personal" || renamed.PhoneNumbers[3].Type != "fax" {
		t.Fatal("contact type subattribute update did not normalize the selected entries")
	}
	current = decode(f.request(t, http.MethodPatch, path, scimPatch(
		map[string]any{"op": "remove", "path": `emails[type eq "personal"].type`},
		map[string]any{"op": "remove", "path": `phoneNumbers[type eq "fax"].type`},
	), renamed.Meta.Version, http.StatusOK).Body.Bytes())
	if current.Emails[3].Type != "" || current.PhoneNumbers[3].Type != "" {
		t.Fatal("contact type subattribute removal did not clear the selected entries")
	}
	other := f
	var err error
	other.directory, err = f.service.CreateDirectory(f.ctx, f.owner.ID, f.owner.SpaceID, enterprise.DirectoryInput{Name: "Other contact directory"})
	if err != nil {
		t.Fatal(err)
	}
	other.request(t, http.MethodPatch, path, patch, current.Meta.Version, http.StatusNotFound)
}

func TestSCIMContactSubattributeAuditFailureRollsBack(t *testing.T) {
	f := newSCIMFixture(t)
	user := scimResource(t, f.request(t, http.MethodPost, "Users", `{
		"externalId":"contact-audit", "userName":"contact-audit@scim.test",
		"phoneNumbers":[{"value":"123","type":"work","display":"Before"}]
	}`, "", http.StatusCreated))
	if _, err := f.store.Pool.Exec(f.ctx, `CREATE FUNCTION reject_contact_subattribute_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action='scim.user.update' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER reject_contact_subattribute_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_contact_subattribute_audit()`); err != nil {
		t.Fatal(err)
	}
	path := "Users/" + user.ID
	patch := scimPatch(map[string]any{"op": "replace", "path": `phoneNumbers[type eq "work"].display`, "value": "After"})
	f.request(t, http.MethodPatch, path, patch, user.Meta.Version, http.StatusServiceUnavailable)
	current := f.request(t, http.MethodGet, path, "", "", http.StatusOK)
	var profile struct {
		PhoneNumbers []enterprise.SCIMPhoneNumber
	}
	if err := json.Unmarshal(current.Body.Bytes(), &profile); err != nil || current.Header().Get("ETag") != user.Meta.Version ||
		len(profile.PhoneNumbers) != 1 || profile.PhoneNumbers[0].Display != "Before" {
		t.Fatal("audit failure retained the changed contact subattribute or version")
	}
	if _, err := f.store.Pool.Exec(f.ctx, `ALTER TABLE audit_logs DISABLE TRIGGER reject_contact_subattribute_audit`); err != nil {
		t.Fatal(err)
	}
	retried := f.request(t, http.MethodPatch, path, patch, user.Meta.Version, http.StatusOK)
	if err := json.Unmarshal(retried.Body.Bytes(), &profile); err != nil || retried.Header().Get("ETag") == user.Meta.Version ||
		len(profile.PhoneNumbers) != 1 || profile.PhoneNumbers[0].Display != "After" {
		t.Fatal("contact subattribute update could not be retried after audit recovery")
	}
}
