package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/testdb"
)

func TestApplicationKeyRevocationAfterRestore(t *testing.T) {
	t.Parallel()
	f := startPublicAuthProcess(t, "https://key-recovery.example.test")
	ctx := t.Context()
	admin := f.registerSpaceAdmin(t, "owner@example.test", "Key recovery", "key-recovery")
	other := f.registerSpaceAdmin(t, "other@example.test", "Different publisher", "other-publisher")
	factor := admin.enrollTOTP()
	space := "/v1/spaces/" + admin.spaceID
	post := func(path string, input any) publicProcessResponse {
		t.Helper()
		return f.request(f.principalURL, http.MethodPost, path, admin.token, "application/json", "", input, http.StatusOK)
	}
	post(space+"/grants", map[string]any{
		"grantee": map[string]string{"member_id": admin.memberID}, "scope": "space",
		"permissions": []string{"auth.applications:manage"},
	})
	permissions := []string{"auth.authz:check"}
	body := map[string]any{
		"name": "Recovery service", "visibility": "private", "manifest_permissions": permissions,
		"redirect_uris": []string{"https://service.example.test/callback"}, "space_id": admin.spaceID,
	}
	f.step(f.principalURL, admin.token, factor, "applications.register", body)
	delete(body, "space_id")
	app := publicProcessData[struct{ ID string }](t, post(space+"/applications", body))
	f.step(f.principalURL, admin.token, factor, "installations.create", map[string]string{
		"space_id": admin.spaceID, "application_id": app.ID, "scope": "space",
	})
	post(space+"/installations", map[string]string{"application_id": app.ID})
	keys := "/v1/applications/" + app.ID + "/api-keys"
	type credential struct {
		Key    application.ManagedKey
		Secret string
	}
	create := func(name string) credential {
		t.Helper()
		input := map[string]any{
			"application_id": app.ID, "name": name, "grants": permissions, "allow_subject_assertion": false,
			"restrict_to": []application.KeyRestriction{{SpaceID: admin.spaceID}},
			"expires_at":  time.Now().UTC().Add(time.Hour).Truncate(time.Second),
		}
		f.step(f.principalURL, admin.token, factor, "applications.keys.create", input)
		delete(input, "application_id")
		key := publicProcessData[credential](t, post(keys, input))
		if key.Secret == "" || key.Key.ID == "" || key.Key.ApplicationID != app.ID || key.Key.RevokedAt != nil {
			t.Fatal("key creation omitted the active application credential")
		}
		return key
	}
	removed, retained := create("Withdraw before recovery"), create("Keep active")
	if removed.Key.ID == retained.Key.ID || removed.Secret == retained.Secret {
		t.Fatal("the two keys did not have independent identities")
	}
	check := func(base string, key credential, status int) {
		t.Helper()
		resp := f.request(base, http.MethodGet, "/server/v1/key", key.Secret, "", "", nil, status)
		if bytes.Contains(resp.body, []byte(key.Secret)) {
			t.Fatal("the discovery response disclosed a credential")
		}
		if status == http.StatusOK {
			info := publicProcessData[application.ManagedKey](t, resp)
			if info.ID != key.Key.ID || info.ApplicationID != app.ID || info.RevokedAt != nil {
				t.Fatal("the server identified a different application or key")
			}
		}
	}
	check(f.serverURL, removed, http.StatusOK)
	check(f.peerServerURL, retained, http.StatusOK)
	sourceDB, err := url.Parse(f.database.AppURL)
	if err != nil {
		t.Fatal("invalid disposable source database URI")
	}
	snapshot, err := f.harness.DumpSnapshot(ctx, strings.TrimPrefix(sourceDB.Path, "/"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(snapshot)
	revoke := func(base, actor, keyID, requestID string, status int) {
		t.Helper()
		reply := f.request(base, http.MethodPost, keys+"/"+keyID+"/revoke", actor, "", "", nil,
			status, http.Header{"X-Request-Id": {requestID}})
		if status == http.StatusOK {
			result := publicProcessData[application.ManagedKey](t, reply)
			if result.ID != keyID || result.ApplicationID != app.ID || result.RevokedAt == nil {
				t.Fatal("revocation did not return the exact retired key")
			}
		}
	}
	audit := func(base, requestID string) string {
		t.Helper()
		result := f.request(base, http.MethodGet, space+"/audit-logs?action=application.key.revoke", admin.token, "", "", nil, http.StatusOK)
		events := publicProcessData[[]struct {
			ResourceID string `json:"resource_id"`
			RequestID  string `json:"request_id"`
			Outcome    string `json:"outcome"`
		}](t, result)
		if len(events) != 1 || events[0].ResourceID != removed.Key.ID || events[0].RequestID != requestID ||
			events[0].Outcome != "success" || bytes.Contains(result.body, []byte(removed.Secret)) || bytes.Contains(result.body, []byte(retained.Secret)) {
			t.Fatal("expected one credential-free revocation audit for this database")
		}
		return events[0].ResourceID
	}
	const original, replay = "req_source_key_revoke", "req_restore_key_revoke"
	revoke(f.principalURL, admin.token, removed.Key.ID, original, http.StatusOK)
	check(f.peerServerURL, removed, http.StatusUnauthorized)
	missing := audit(f.peerURL, original)

	// This older snapshot is intentionally reachable only on the disposable
	// loopback listeners. The source audit survives outside its recovery point.
	recovery, err := testdb.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recovery.Close(context.Background()) })
	db, err := recovery.RestoreArchive(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	process := f.startProcess(f.binary, db)
	principal, err := process.PortEndpoint(ctx, "8080/tcp", "http")
	if err != nil {
		t.Fatal("resolve the restored principal listener")
	}
	server, err := process.PortEndpoint(ctx, "8081/tcp", "http")
	if err != nil {
		t.Fatal("resolve the restored server listener")
	}
	revoke(principal, other.token, missing, "req_other_publisher", http.StatusForbidden)
	check(server, removed, http.StatusOK)
	revoke(principal, admin.token, missing, replay, http.StatusOK)
	check(server, removed, http.StatusUnauthorized)
	check(server, retained, http.StatusOK)
	audit(principal, replay)
	check(f.serverURL, removed, http.StatusUnauthorized)
	check(f.serverURL, retained, http.StatusOK)
	audit(f.principalURL, original)
}
