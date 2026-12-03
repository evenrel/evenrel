package protocol

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestSCIMQualifiedPatchPathsPreserveVersionAndIsolation(t *testing.T) {
	f := newSCIMFixture(t)
	alice, bob := f.user(t, "qualified-alice", true), f.user(t, "qualified-bob", true)
	userPath := "Users/" + alice.ID
	userPatch := scimPatch(
		map[string]any{"op": "replace", "path": scimUser + ":displayName", "value": "Alice Example"},
		map[string]any{"op": "add", "path": strings.ToUpper(scimUser) + ":name.givenName", "value": "Alice"},
		map[string]any{"op": "add", "path": scimUser + ":emails", "value": map[string]any{"value": "old@scim.test", "type": "work"}},
		map[string]any{"op": "replace", "path": scimUser + `:emails[type eq "work"].value`, "value": "new@scim.test"},
		map[string]any{"op": "add", "path": scimUser + ":phoneNumbers", "value": map[string]any{"value": "+1 202 555 0180", "type": "work"}},
		map[string]any{"op": "replace", "path": scimUser + `:phoneNumbers[type eq "work"]`, "value": map[string]any{"display": "Office"}},
	)
	f.request(t, http.MethodPatch, userPath, userPatch, `W/"999"`, http.StatusPreconditionFailed)
	updatedResponse := f.request(t, http.MethodPatch, userPath, userPatch, alice.Meta.Version, http.StatusOK)
	updated := scimResource(t, updatedResponse)
	var contacts struct {
		Emails []struct {
			Value string `json:"value"`
		} `json:"emails"`
		Phones []struct {
			Display string `json:"display"`
		} `json:"phoneNumbers"`
	}
	if err := json.Unmarshal(updatedResponse.Body.Bytes(), &contacts); err != nil || updated.Meta.Version == alice.Meta.Version ||
		updated.DisplayName != "Alice Example" || updated.Name["givenName"] != "Alice" || len(contacts.Emails) != 1 ||
		contacts.Emails[0].Value != "new@scim.test" || len(contacts.Phones) != 1 || contacts.Phones[0].Display != "Office" {
		t.Fatal("qualified user paths did not apply the ordered patch")
	}
	for _, invalid := range []string{scimGroup + ":displayName", scimUser + ":", "urn:example:unknown:displayName"} {
		bad := scimPatch(
			map[string]any{"op": "replace", "path": scimUser + ":displayName", "value": "Must roll back"},
			map[string]any{"op": "replace", "path": invalid, "value": "invalid"},
		)
		f.request(t, http.MethodPatch, userPath, bad, updated.Meta.Version, http.StatusBadRequest)
		current := scimResource(t, f.request(t, http.MethodGet, userPath, "", "", http.StatusOK))
		if current.Meta.Version != updated.Meta.Version || current.DisplayName != updated.DisplayName {
			t.Fatal("invalid qualified user path changed the resource")
		}
	}
	groupBody, err := json.Marshal(map[string]any{
		"externalId": "qualified-group", "displayName": "Qualified", "members": []map[string]string{{"value": alice.ID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	group := scimResource(t, f.request(t, http.MethodPost, "Groups", string(groupBody), "", http.StatusCreated))
	groupPath := "Groups/" + group.ID
	groupPatch := scimPatch(
		map[string]any{"op": "add", "path": scimGroup + ":members", "value": map[string]string{"value": bob.ID}},
		map[string]any{"op": "remove", "path": strings.ToUpper(scimGroup) + `:members[value eq "` + alice.ID + `"]`},
		map[string]any{"op": "replace", "path": scimGroup + ":displayName", "value": "Renamed"},
	)
	f.request(t, http.MethodPatch, groupPath, groupPatch, `W/"999"`, http.StatusPreconditionFailed)
	changed := scimResource(t, f.request(t, http.MethodPatch, groupPath, groupPatch, group.Meta.Version, http.StatusOK))
	if changed.Meta.Version == group.Meta.Version || changed.DisplayName != "Renamed" || len(changed.Members) != 1 || changed.Members[0].Value != bob.ID {
		t.Fatal("qualified group paths did not preserve ordered membership changes")
	}
	bad := scimPatch(
		map[string]any{"op": "replace", "path": scimGroup + ":displayName", "value": "Must roll back"},
		map[string]any{"op": "remove", "path": scimUser + `:members[value eq "` + bob.ID + `"]`},
	)
	f.request(t, http.MethodPatch, groupPath, bad, changed.Meta.Version, http.StatusBadRequest)
	current := scimResource(t, f.request(t, http.MethodGet, groupPath, "", "", http.StatusOK))
	if current.Meta.Version != changed.Meta.Version || current.DisplayName != changed.DisplayName || len(current.Members) != 1 || current.Members[0].Value != bob.ID {
		t.Fatal("invalid qualified group path changed membership or version")
	}
	updated = scimResource(t, f.request(t, http.MethodGet, userPath, "", "", http.StatusOK))
	if _, err := f.store.Pool.Exec(f.ctx, `CREATE FUNCTION reject_qualified_patch_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action IN ('scim.user.update', 'scim.group.update') THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END; $$;
		CREATE TRIGGER reject_qualified_patch_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_qualified_patch_audit()`); err != nil {
		t.Fatal(err)
	}
	userRetry := scimPatch(map[string]any{"op": "replace", "path": scimUser + ":displayName", "value": "After retry"})
	groupRetry := scimPatch(map[string]any{"op": "replace", "path": scimGroup + ":displayName", "value": "After retry"})
	f.request(t, http.MethodPatch, userPath, userRetry, updated.Meta.Version, http.StatusServiceUnavailable)
	f.request(t, http.MethodPatch, groupPath, groupRetry, changed.Meta.Version, http.StatusServiceUnavailable)
	userAfterFailure := scimResource(t, f.request(t, http.MethodGet, userPath, "", "", http.StatusOK))
	groupAfterFailure := scimResource(t, f.request(t, http.MethodGet, groupPath, "", "", http.StatusOK))
	if userAfterFailure.Meta.Version != updated.Meta.Version || userAfterFailure.DisplayName != updated.DisplayName ||
		groupAfterFailure.Meta.Version != changed.Meta.Version || groupAfterFailure.DisplayName != changed.DisplayName {
		t.Fatal("failed qualified PATCH changed a resource without its audit")
	}
	if _, err := f.store.Pool.Exec(f.ctx, `DROP TRIGGER reject_qualified_patch_audit ON audit_logs`); err != nil {
		t.Fatal(err)
	}
	if retry := scimResource(t, f.request(t, http.MethodPatch, userPath, userRetry, updated.Meta.Version, http.StatusOK)); retry.DisplayName != "After retry" {
		t.Fatal("qualified user PATCH could not retry after audit recovery")
	}
	if retry := scimResource(t, f.request(t, http.MethodPatch, groupPath, groupRetry, changed.Meta.Version, http.StatusOK)); retry.DisplayName != "After retry" {
		t.Fatal("qualified group PATCH could not retry after audit recovery")
	}
}
