package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/testdb"
)

type directoryRecoveryDeployment struct {
	harness   *testdb.Harness
	source    testdb.Database
	sourceURL string
	admin     string
	outsider  string
	factor    string
	spaceID   string
	start     func(testdb.Database) string
	step      func(base, token, secret, operation string, data any)
	request   func(base, method, path, token, contentType, version string, input any, expected int, extra ...http.Header) publicProcessResponse
}

func TestSCIMDirectoryCredentialRotationAfterRestore(t *testing.T) {
	t.Parallel()
	testSCIMDirectoryProcess(t, true)
}

func checkDirectoryCredentialRecovery(t *testing.T, f directoryRecoveryDeployment) {
	t.Helper()
	ctx := t.Context()
	const jsonType, scimType = "application/json", "application/scim+json"
	const name = "Recovery rehearsal"
	spacePath := "/v1/spaces/" + f.spaceID
	directories := spacePath + "/directories"
	type directory struct {
		ID      string `json:"id"`
		Version int64  `json:"version"`
		Token   string `json:"token"`
	}
	f.step(f.sourceURL, f.admin, f.factor, "directories.create", map[string]any{
		"operation": "directories.create", "space_id": f.spaceID, "name": name, "sso_connection_id": nil, "sso_identity_claim": nil,
	})
	first := publicProcessData[directory](t, f.request(f.sourceURL, http.MethodPost, directories, f.admin, jsonType, "",
		map[string]string{"name": name}, http.StatusOK))
	if first.ID == "" || first.Token == "" || first.Version <= 0 {
		t.Fatal("directory creation omitted its identity, version or one-time credential")
	}
	users := "/scim/v2/" + first.ID + "/Users"
	employee := scimDeltaProcessResource(t, f.request(f.sourceURL, http.MethodPost, users, first.Token, scimType, "",
		map[string]any{"userName": "recovery-worker@example.test", "externalId": "recovery-worker", "active": true}, http.StatusCreated))
	if employee.ID == "" || employee.Meta.Version == "" || !employee.Active {
		t.Fatal("the source could not provision the rehearsal employee")
	}
	sourceDB, err := url.Parse(f.source.AppURL)
	if err != nil {
		t.Fatal("invalid disposable source database URI")
	}
	archive, err := f.harness.DumpSnapshot(ctx, strings.TrimPrefix(sourceDB.Path, "/"))
	if err != nil {
		t.Fatal(err)
	}
	rotate := func(base string, version int64, requestID string, proof bool, expected int) publicProcessResponse {
		t.Helper()
		if proof {
			f.step(base, f.admin, f.factor, "directories.update", map[string]any{
				"operation": "directories.update", "space_id": f.spaceID, "directory_id": first.ID, "version": version,
				"name": "", "rotate_token": true, "sso_connection_id": nil, "sso_identity_claim": nil,
			})
		}
		return f.request(base, http.MethodPatch, directories+"/"+first.ID, f.admin, jsonType, fmt.Sprintf(`W/"%d"`, version),
			map[string]bool{"rotate_token": true}, expected, http.Header{"X-Request-Id": {requestID}})
	}
	const sourceRequest, recoveryRequest = "req_source_rotate", "req_recovery_rotate"
	second := publicProcessData[directory](t, rotate(f.sourceURL, first.Version, sourceRequest, true, http.StatusOK))
	if second.ID != first.ID || second.Version <= first.Version || second.Token == "" || second.Token == first.Token {
		t.Fatal("the source did not advance its directory version and rotate to a distinct credential")
	}
	userPath := users + "/" + employee.ID
	read := func(base, token string, expected int) publicProcessResponse {
		t.Helper()
		return f.request(base, http.MethodGet, userPath, token, "", "", nil, expected)
	}
	read(f.sourceURL, first.Token, http.StatusUnauthorized)
	read(f.sourceURL, second.Token, http.StatusOK)

	recovery, err := testdb.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recovery.Close(context.Background()) })
	recovered, err := recovery.RestoreArchive(ctx, archive)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recovered.Close(context.Background()) })
	recoveryURL := f.start(recovered)
	f.request(recoveryURL, http.MethodGet, "/v1/me/members", f.outsider, "", "", nil, http.StatusOK)
	f.request(recoveryURL, http.MethodGet, directories, f.outsider, "", "", nil, http.StatusForbidden)
	initial := scimDeltaProcessResource(t, read(recoveryURL, first.Token, http.StatusOK))
	if initial.ID != employee.ID || initial.Meta.Version != employee.Meta.Version || !initial.Active {
		t.Fatal("restored directory credential did not read the exact pre-rotation employee")
	}
	read(recoveryURL, second.Token, http.StatusUnauthorized)
	if result := rotate(recoveryURL, first.Version, "req_recovery_no_proof", false, http.StatusForbidden); !bytes.Contains(result.body, []byte("STEP_UP_REQUIRED")) {
		t.Fatal("the recovered service did not require fresh step-up")
	}
	f.step(recoveryURL, f.admin, f.factor, "directories.list", map[string]string{"operation": "directories.list", "space_id": f.spaceID})
	list := f.request(recoveryURL, http.MethodGet, directories, f.admin, "", "", nil, http.StatusOK)
	rows := publicProcessData[[]directory](t, list)
	if len(rows) != 1 || rows[0].ID != first.ID || rows[0].Version != first.Version || rows[0].Token != "" ||
		bytes.Contains(list.body, []byte(first.Token)) || bytes.Contains(list.body, []byte(second.Token)) {
		t.Fatal("restored settings did not expose the pre-rotation version and withhold credentials")
	}
	rotate(recoveryURL, second.Version, "req_recovery_wrong_version", true, http.StatusPreconditionFailed)
	third := publicProcessData[directory](t, rotate(recoveryURL, rows[0].Version, recoveryRequest, true, http.StatusOK))
	if third.ID != first.ID || third.Version <= first.Version || third.Token == "" || third.Token == first.Token || third.Token == second.Token {
		t.Fatal("recovered service did not issue a new directory credential and version")
	}
	read(recoveryURL, first.Token, http.StatusUnauthorized)
	read(recoveryURL, second.Token, http.StatusUnauthorized)
	read(recoveryURL, third.Token, http.StatusOK)
	read(f.sourceURL, first.Token, http.StatusUnauthorized)
	read(f.sourceURL, third.Token, http.StatusUnauthorized)
	change := scimDeltaProcessResource(t, f.request(recoveryURL, http.MethodPatch, userPath, third.Token, scimType, employee.Meta.Version,
		map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []map[string]any{
			{"op": "replace", "path": "displayName", "value": "Recovery employee"},
		}}, http.StatusOK))
	verified := scimDeltaProcessResource(t, read(recoveryURL, third.Token, http.StatusOK))
	source := scimDeltaProcessResource(t, read(f.sourceURL, second.Token, http.StatusOK))
	if change.Meta.Version == employee.Meta.Version || verified.Meta.Version != change.Meta.Version || verified.DisplayName != "Recovery employee" ||
		source.Meta.Version != employee.Meta.Version || source.DisplayName != employee.DisplayName {
		t.Fatal("the recovered directory update was missing or affected the source")
	}
	for base, requestID := range map[string]string{f.sourceURL: sourceRequest, recoveryURL: recoveryRequest} {
		result := f.request(base, http.MethodGet, spacePath+"/audit-logs?action=directory.token.rotate", f.admin, "", "", nil, http.StatusOK)
		events := publicProcessData[[]struct {
			ResourceID string `json:"resource_id"`
			Outcome    string `json:"outcome"`
			RequestID  string `json:"request_id"`
		}](t, result)
		if len(events) != 1 || events[0].RequestID != requestID || events[0].ResourceID != first.ID || events[0].Outcome != "success" {
			t.Fatal("expected one successful local rotation audit event with the matching request and directory")
		}
		for _, token := range []string{first.Token, second.Token, third.Token} {
			if bytes.Contains(result.body, []byte(token)) {
				t.Fatal("directory credential appeared in the rotation audit")
			}
		}
	}
}
