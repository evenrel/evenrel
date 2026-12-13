package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/testdb"
)

func scimDeltaProcessResource(t *testing.T, response publicProcessResponse) scimDeltaResource {
	t.Helper()
	var resource scimDeltaResource
	if err := json.Unmarshal(response.body, &resource); err != nil || resource.ID == "" || resource.Meta.Version == "" {
		t.Fatal("invalid SCIM resource or version")
	}
	return resource
}

type scimDeltaResource struct {
	DisplayName string            `json:"displayName"`
	ExternalID  string            `json:"externalId"`
	Title       string            `json:"title"`
	ID          string            `json:"id"`
	Active      bool              `json:"active"`
	UserName    string            `json:"userName"`
	Name        map[string]string `json:"name"`
	Emails      []struct {
		Value   string `json:"value"`
		Type    string `json:"type"`
		Display string `json:"display"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
	PhoneNumbers []struct {
		Value   string `json:"value"`
		Type    string `json:"type"`
		Display string `json:"display"`
		Primary bool   `json:"primary"`
	} `json:"phoneNumbers"`
	Members []struct {
		Value     string `json:"value"`
		Reference string `json:"$ref"`
	} `json:"members"`
	Groups []struct {
		Value string `json:"value"`
	} `json:"groups"`
	Meta struct {
		Version      string `json:"version"`
		LastModified string `json:"lastModified"`
	} `json:"meta"`
}

func TestSCIMDirectoryDeltaThroughPublicProcess(t *testing.T) {
	t.Parallel()
	testSCIMDirectoryProcess(t, false)
}

func testSCIMDirectoryProcess(t *testing.T, recoverCredential bool) {
	t.Helper()
	ctx := t.Context()
	f := startPublicAuthProcess(t, "http://localhost")
	account := f.registerSpaceAdmin(t, "admin@example.test", "SCIM Delta", "scim-delta")
	principalURL, peerURL, serverURL, peerServerURL := f.principalURL, f.peerURL, f.serverURL, f.peerServerURL
	opsURL, peerOpsURL, request, step := f.opsURL, f.peerOpsURL, f.request, f.step
	harness, admin := f.harness, account.token
	const jsonType, scimType = "application/json", "application/scim+json"
	const userSchema = "urn:ietf:params:scim:schemas:core:2.0:User"
	const groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	if recoverCredential {
		outsider := publicProcessData[struct {
			Tokens struct {
				Access string `json:"access_token"`
			} `json:"tokens"`
		}](t, request(principalURL, http.MethodPost, "/v1/auth/sign-up", "", jsonType, "", map[string]string{
			"email": "unrelated-recovery-user@example.test", "password": f.random(),
		}, http.StatusOK))
		checkDirectoryCredentialRecovery(t, directoryRecoveryDeployment{
			harness: harness, source: f.database, sourceURL: principalURL, admin: admin, outsider: outsider.Tokens.Access,
			factor: account.enrollTOTP(), spaceID: account.spaceID,
			request: request, step: step, start: func(recovered testdb.Database) string {
				replica := f.startProcess(f.binary, recovered)
				endpoint, err := replica.PortEndpoint(ctx, "8080/tcp", "http")
				if err != nil {
					t.Fatal("resolve isolated recovery endpoint")
				}
				return endpoint
			},
		})
		return
	}
	request(peerURL, http.MethodGet, "/v1/me/members", admin, "", "", nil, http.StatusOK)
	type userTokens struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		ID      string `json:"session_id"`
	}
	attempt := publicProcessData[struct {
		ID string `json:"attempt_id"`
	}](t, request(peerURL, http.MethodPost, "/v1/auth/sign-in", "", jsonType, "", map[string]string{"email": "admin@example.test"}, http.StatusOK))
	if attempt.ID == "" {
		t.Fatal("second-device sign-in omitted its attempt")
	}
	secondDevice := publicProcessData[struct {
		Tokens userTokens `json:"tokens"`
	}](t, request(peerURL, http.MethodPost, "/v1/auth/sign-in/"+attempt.ID, "", jsonType, "", map[string]string{"password": account.password}, http.StatusOK)).Tokens
	otherAccount := publicProcessData[struct {
		Tokens userTokens `json:"tokens"`
	}](t, request(peerURL, http.MethodPost, "/v1/auth/sign-up", "", jsonType, "", map[string]string{
		"email": "independent@example.test", "password": f.random(),
	}, http.StatusOK)).Tokens
	if secondDevice.ID == "" || secondDevice.Access == "" || secondDevice.Refresh == "" ||
		otherAccount.ID == "" || otherAccount.Access == "" || otherAccount.Refresh == "" {
		t.Fatal("test accounts did not receive complete session credentials")
	}
	listDevices := func(base, token string) []struct {
		ID string `json:"id"`
	} {
		t.Helper()
		return publicProcessData[[]struct {
			ID string `json:"id"`
		}](t, request(base, http.MethodGet, "/v1/me/sessions", token, "", "", nil, http.StatusOK))
	}
	foundDevice := func(list []struct {
		ID string `json:"id"`
	}, id string) bool {
		for _, device := range list {
			if device.ID == id {
				return true
			}
		}
		return false
	}
	if !foundDevice(listDevices(principalURL, admin), secondDevice.ID) ||
		foundDevice(listDevices(peerURL, otherAccount.Access), secondDevice.ID) {
		t.Fatal("session lists did not respect account ownership across processes")
	}
	request(peerURL, http.MethodDelete, "/v1/me/sessions/"+secondDevice.ID, otherAccount.Access, "", "", nil, http.StatusNotFound)
	request(principalURL, http.MethodDelete, "/v1/me/sessions/"+otherAccount.ID, admin, "", "", nil, http.StatusNotFound)
	request(peerURL, http.MethodGet, "/v1/me/sessions", secondDevice.Access, "", "", nil, http.StatusOK)
	const sessionAuditRequestID = "req_process_session_audit"
	revocation := publicProcessData[struct {
		Revoked bool `json:"revoked"`
	}](t, request(principalURL, http.MethodDelete, "/v1/me/sessions/"+secondDevice.ID, admin, "", "", nil, http.StatusOK,
		http.Header{"X-Request-Id": {sessionAuditRequestID}}))
	if !revocation.Revoked {
		t.Fatal("the device revocation was not acknowledged")
	}
	auditFilter := url.Values{
		"action": {"auth.session.revoke"}, "request_id": {sessionAuditRequestID}, "user_id": {account.userID},
	}.Encode()
	auditPath := "/ops/v1/audit-logs?" + auditFilter
	exportPath := "/ops/v1/audit-exports?format=jsonl&" + auditFilter
	checkSessionAudit := func(base, token string) {
		t.Helper()
		response := request(base, http.MethodGet, auditPath, token, "", "", nil, http.StatusOK,
			http.Header{"X-Request-Id": {"req_process_audit_query"}})
		events := publicProcessData[[]struct {
			Action       string         `json:"action"`
			UserID       string         `json:"user_id"`
			RequestID    string         `json:"request_id"`
			ResourceType string         `json:"resource_type"`
			ResourceID   string         `json:"resource_id"`
			SpaceID      string         `json:"space_id"`
			Metadata     map[string]any `json:"metadata"`
		}](t, response)
		if len(events) != 1 || events[0].Action != "auth.session.revoke" || events[0].UserID != account.userID ||
			events[0].RequestID != sessionAuditRequestID || events[0].ResourceType != "session" || events[0].ResourceID != secondDevice.ID ||
			events[0].SpaceID != "" {
			t.Fatal("operator query did not return the unique account session audit event")
		}
		actorSession, ok := events[0].Metadata["actor_session_id"].(string)
		if !ok || actorSession == "" {
			t.Fatal("account session audit omitted the acting session")
		}
		for _, credential := range []string{f.operatorToken, token, admin, secondDevice.Access, secondDevice.Refresh} {
			if credential != "" && strings.Contains(string(response.body), credential) {
				t.Fatal("operator query exposed a session credential")
			}
		}
		download := request(base, http.MethodGet, exportPath, token, "", "", nil, http.StatusOK,
			http.Header{"X-Request-Id": {"req_process_session_export"}})
		var exported audit.Event
		if json.Unmarshal(download.body, &exported) != nil || exported.Action != events[0].Action || exported.UserID != account.userID ||
			exported.RequestID != sessionAuditRequestID || exported.ResourceID != secondDevice.ID || exported.SpaceID != "" || download.nextCursor != "" {
			t.Fatal("operator download lost the account-level revocation or exposed an unrelated event")
		}
		for _, private := range []string{actorSession, f.operatorToken, token, admin, secondDevice.Access, secondDevice.Refresh} {
			if private != "" && bytes.Contains(download.body, []byte(private)) {
				t.Fatal("operator download exposed a credential or the acting session")
			}
		}
	}
	checkSessionAudit(peerOpsURL, f.operatorToken)
	request(peerURL, http.MethodGet, "/v1/me/sessions", secondDevice.Access, "", "", nil, http.StatusUnauthorized)
	request(peerURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{"refresh_token": secondDevice.Refresh}, http.StatusBadRequest)
	if foundDevice(listDevices(peerURL, admin), secondDevice.ID) {
		t.Fatal("peer still listed the revoked device")
	}
	independentRefresh := publicProcessData[userTokens](t, request(principalURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": otherAccount.Refresh,
	}, http.StatusOK))
	if independentRefresh.ID != otherAccount.ID || independentRefresh.Access == "" || independentRefresh.Refresh == "" {
		t.Fatal("revoking a different account's device affected the independent session")
	}
	request(peerURL, http.MethodGet, "/v1/me/sessions", independentRefresh.Access, "", "", nil, http.StatusOK)
	factor := account.enrollTOTP()
	spaceID := account.spaceID
	spacePath := "/v1/spaces/" + spaceID
	request(principalURL, http.MethodPost, spacePath+"/grants", admin, jsonType, "", map[string]any{
		"grantee": map[string]string{"member_id": account.memberID}, "permissions": []string{"auth.applications:manage", "auth.authz:explain", "auth.tokens:introspect"}, "scope": "space",
	}, http.StatusOK)
	appBody := map[string]any{
		"name": "Directory authorization verifier", "visibility": "private",
		"redirect_uris":        []string{"https://workspace.example.test/callback"},
		"manifest_permissions": []string{"auth.authz:check", "auth.authz:explain", "auth.tokens:introspect"},
	}
	step(principalURL, admin, factor, "applications.register", map[string]any{
		"space_id": spaceID, "name": appBody["name"], "visibility": appBody["visibility"],
		"redirect_uris": appBody["redirect_uris"], "manifest_permissions": appBody["manifest_permissions"],
	})
	app := publicProcessData[struct {
		ID string `json:"id"`
	}](t, request(principalURL, http.MethodPost, spacePath+"/applications", admin, jsonType, "", appBody, http.StatusOK))
	if app.ID == "" {
		t.Fatal("application registration omitted its ID")
	}
	step(principalURL, admin, factor, "installations.create", map[string]string{
		"space_id": spaceID, "application_id": app.ID, "scope": "space",
	})
	request(principalURL, http.MethodPost, spacePath+"/installations", admin, jsonType, "", map[string]string{"application_id": app.ID}, http.StatusOK)
	keyExpiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	restrictions := []map[string]any{{"space_id": spaceID, "include_descendants": false}}
	keyBody := map[string]any{
		"name": "directory-check", "grants": []string{"auth.authz:check", "auth.authz:explain", "auth.tokens:introspect"}, "restrict_to": restrictions,
		"expires_at": keyExpiry, "allow_subject_assertion": true,
	}
	step(principalURL, admin, factor, "applications.keys.create", map[string]any{
		"application_id": app.ID, "name": keyBody["name"], "grants": keyBody["grants"],
		"restrict_to": restrictions, "expires_at": keyExpiry, "allow_subject_assertion": true,
	})
	serverKey := publicProcessData[struct {
		Secret string `json:"secret"`
	}](t, request(principalURL, http.MethodPost, "/v1/applications/"+app.ID+"/api-keys", admin, jsonType, "", keyBody, http.StatusOK)).Secret
	if serverKey == "" {
		t.Fatal("application key creation omitted its one-time secret")
	}
	request(principalURL, http.MethodPost, spacePath+"/grants", admin, jsonType, "", map[string]any{
		"grantee": map[string]string{"member_id": account.memberID}, "permissions": []string{"auth.agents:create"}, "scope": "space",
	}, http.StatusOK)
	agentBody := map[string]any{"name": "Batch approval agent", "source": "manual", "expires_at": time.Now().UTC().Add(time.Hour).Truncate(time.Second)}
	step(principalURL, admin, factor, "me.agents.create", agentBody)
	batchAgent := publicProcessData[struct {
		Agent struct {
			ID string `json:"id"`
		} `json:"agent"`
		Key string `json:"agent_key"`
	}](t, request(principalURL, http.MethodPost, "/v1/me/agents", admin, jsonType, "", agentBody, http.StatusOK))
	if batchAgent.Agent.ID == "" || batchAgent.Key == "" {
		t.Fatal("batch approval agent creation omitted its identity or credential")
	}
	request(principalURL, http.MethodPut, "/v1/me/agents/"+batchAgent.Agent.ID+"/grants", admin, jsonType, "", map[string]any{
		"permissions": []string{"auth.bindings:manage"}, "scope": "space",
	}, http.StatusOK)
	approvalCheck := map[string]any{
		"subject": map[string]string{"member_id": batchAgent.Agent.ID}, "action": "auth.bindings:manage",
		"resource": map[string]string{"type": "space", "id": spaceID, "space_id": spaceID},
	}
	beforeApproval := publicProcessData[struct {
		Decision string `json:"decision"`
		DenyCode string `json:"deny_code"`
	}](t, request(serverURL, http.MethodPost, "/server/v1/authz/check", serverKey, jsonType, "", approvalCheck, http.StatusOK))
	if beforeApproval.Decision != "deny" || beforeApproval.DenyCode != "APPROVAL_REQUIRED" {
		t.Fatal("batch test action did not require human approval")
	}
	digest := sha256.Sum256([]byte("batch approval request"))
	approval := publicProcessData[struct {
		ID string `json:"id"`
	}](t, request(serverURL, http.MethodPost, "/server/v1/approvals", serverKey, jsonType, "", map[string]any{
		"subject": approvalCheck["subject"], "action": approvalCheck["action"], "resource": approvalCheck["resource"],
		"request_digest": hex.EncodeToString(digest[:]), "reason": "Batch approval test",
	}, http.StatusOK))
	if approval.ID == "" {
		t.Fatal("batch approval request omitted its ID")
	}
	step(principalURL, admin, factor, "approvals.approve", map[string]string{"approval_id": approval.ID})
	request(principalURL, http.MethodPost, "/v1/approvals/"+approval.ID+"/approve", admin, "", "", nil, http.StatusOK)
	invalidCheck := map[string]any{"subject": map[string]string{}, "action": "auth.bindings:manage", "resource": approvalCheck["resource"]}
	request(serverURL, http.MethodPost, "/server/v1/authz/batch-check", serverKey, jsonType, "", map[string]any{
		"requests": []any{approvalCheck, invalidCheck},
	}, http.StatusBadRequest)
	approvalAuditPath := spacePath + "/audit-logs?" + url.Values{"action": {"approval.consume"}, "member_id": {batchAgent.Agent.ID}}.Encode()
	auditCount := func() int {
		t.Helper()
		return len(publicProcessData[[]json.RawMessage](t, request(principalURL, http.MethodGet, approvalAuditPath, admin, "", "", nil, http.StatusOK)))
	}
	if auditCount() != 0 {
		t.Fatal("failed batch retained an approval consumption audit")
	}
	decisions := publicProcessData[[]struct {
		Decision string `json:"decision"`
		DenyCode string `json:"deny_code"`
	}](t, request(peerServerURL, http.MethodPost, "/server/v1/authz/batch-check", serverKey, jsonType, "", map[string]any{
		"requests": []any{approvalCheck, approvalCheck},
	}, http.StatusOK))
	if len(decisions) != 2 || decisions[0].Decision != "allow" || decisions[1].Decision != "deny" || decisions[1].DenyCode != "APPROVAL_REQUIRED" || auditCount() != 1 {
		t.Fatal("successful batch did not consume exactly one approval and retain its audit")
	}
	renewedAdmin := publicProcessData[userTokens](t, request(peerURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": account.refresh, "member_id": account.memberID,
	}, http.StatusOK))
	if renewedAdmin.Access == "" || renewedAdmin.Refresh == "" {
		t.Fatal("administrator session refresh omitted its credentials")
	}
	admin = renewedAdmin.Access
	step(principalURL, admin, factor, "directories.create", map[string]any{
		"operation": "directories.create", "space_id": spaceID, "name": "Workforce", "sso_connection_id": nil, "sso_identity_claim": nil,
	})
	directory := publicProcessData[struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}](t, request(principalURL, http.MethodPost, spacePath+"/directories", admin, jsonType, "", map[string]string{"name": "Workforce"}, http.StatusOK))
	if directory.ID == "" || directory.Token == "" {
		t.Fatal("directory creation omitted its ID or one-time credential")
	}
	scimPath := "/scim/v2/" + directory.ID
	assertNotModified := func(base, path, token, version string) {
		t.Helper()
		result := request(base, http.MethodGet, path, token, "", "", nil, http.StatusNotModified, http.Header{"If-None-Match": {version}})
		if len(result.body) != 0 || result.etag != version {
			t.Fatal("conditional SCIM read lost its validator or returned a body")
		}
	}
	provision := func(kind string, data any) scimDeltaResource {
		t.Helper()
		return scimDeltaProcessResource(t, request(principalURL, http.MethodPost, scimPath+"/"+kind, directory.Token, scimType, "", data, http.StatusCreated))
	}
	anchor := publicProcessData[struct {
		ID string `json:"id"`
	}](t, request(principalURL, http.MethodPost, spacePath+"/groups", admin, jsonType, "", map[string]string{"name": "Resource group"}, http.StatusOK))
	covered := provision("Users", map[string]any{"externalId": "covered", "userName": "covered@example.test", "displayName": "Covered Σ worker", "title": "Staff Engineer", "active": true,
		"emails":       []map[string]any{{"value": "work@example.test", "type": "work", "primary": true}},
		"phoneNumbers": []map[string]any{{"value": "tel:+1-201-555-0123", "type": "work", "primary": true}}})
	if covered.Title != "Staff Engineer" {
		t.Fatal("SCIM creation did not return the title")
	}
	directoryAuditCount := func(action string) int {
		t.Helper()
		path := spacePath + "/audit-logs?" + url.Values{"action": {action}}.Encode()
		return len(publicProcessData[[]json.RawMessage](t, request(peerURL, http.MethodGet, path, admin, "", "", nil, http.StatusOK)))
	}
	beforeInvalidCreate := directoryAuditCount("scim.user.create")
	if beforeInvalidCreate == 0 {
		t.Fatal("the valid directory user did not produce a creation audit")
	}
	request(principalURL, http.MethodPost, scimPath+"/Users", directory.Token, scimType, "", map[string]any{
		"externalId": "invalid-control", "userName": "bad\x01@example.test", "active": true,
	}, http.StatusBadRequest)
	request(principalURL, http.MethodPost, scimPath+"/Users", directory.Token, scimType, "", map[string]any{
		"externalId": "invalid-email", "userName": "email@example.test", "active": true,
		"emails": []map[string]string{{"value": "bad\u0085@example.test", "type": "work"}},
	}, http.StatusBadRequest)
	beforeInvalidGroupCreate := directoryAuditCount("scim.group.create")
	for _, externalID := range []string{"staff\u0085group", "staff\ufffdgroup", "staff\x00group"} {
		request(principalURL, http.MethodPost, scimPath+"/Users", directory.Token, scimType, "", map[string]string{
			"externalId": externalID, "userName": "invalid-external-id@example.test",
		}, http.StatusBadRequest)
		request(peerURL, http.MethodPost, scimPath+"/Groups", directory.Token, scimType, "", map[string]string{
			"externalId": externalID, "displayName": "Invalid external ID",
		}, http.StatusBadRequest)
	}
	if directoryAuditCount("scim.user.create") != beforeInvalidCreate || directoryAuditCount("scim.group.create") != beforeInvalidGroupCreate {
		t.Fatal("malformed directory provisioning produced a creation audit")
	}
	if legacyBinary := os.Getenv("EVENREL_TEST_LEGACY_SCIM_EXTERNAL_ID_BINARY"); legacyBinary != "" {
		legacyProcess := f.startProcess(legacyBinary, f.database)
		legacyURL, err := legacyProcess.PortEndpoint(ctx, "8080/tcp", "http")
		if err != nil {
			t.Fatal("resolve legacy SCIM listener")
		}
		const legacyExternalID = "legacy\u0085identifier"
		legacyResources := []struct {
			collection string
			input      map[string]any
		}{
			{"Users", map[string]any{"externalId": legacyExternalID, "userName": "legacy-external-id@example.test", "displayName": "Legacy user"}},
			{"Groups", map[string]any{"externalId": legacyExternalID, "displayName": "Legacy group"}},
		}
		for _, resource := range legacyResources {
			collectionPath := scimPath + "/" + resource.collection
			created := scimDeltaProcessResource(t, request(legacyURL, http.MethodPost, collectionPath, directory.Token, scimType, "", resource.input, http.StatusCreated))
			resourcePath := collectionPath + "/" + created.ID
			fetched := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, resourcePath, directory.Token, "", "", nil, http.StatusOK))
			resource.input["displayName"] = "Updated " + resource.collection
			if resource.collection == "Users" {
				resource.input["active"] = false
			}
			replaced := scimDeltaProcessResource(t, request(peerURL, http.MethodPut, resourcePath, directory.Token, scimType, fetched.Meta.Version, resource.input, http.StatusOK))
			if fetched.ExternalID != legacyExternalID || replaced.ExternalID != legacyExternalID || replaced.ID != created.ID ||
				replaced.Meta.Version == fetched.Meta.Version || replaced.DisplayName != resource.input["displayName"] ||
				(resource.collection == "Users" && replaced.Active) {
				t.Fatal("the new Auth processes could not read and update a legacy external ID by resource ID")
			}
			request(principalURL, http.MethodDelete, resourcePath, directory.Token, "", replaced.Meta.Version, nil, http.StatusNoContent)
			request(peerURL, http.MethodGet, resourcePath, directory.Token, "", "", nil, http.StatusNotFound)
		}
		if err := legacyProcess.Terminate(ctx); err != nil {
			t.Fatal("stop legacy SCIM process")
		}
	}
	if legacyBinary := os.Getenv("EVENREL_TEST_LEGACY_AUTH_BINARY"); legacyBinary != "" {
		legacyProcess := f.startProcess(legacyBinary, f.database)
		legacyURL, err := legacyProcess.PortEndpoint(ctx, "8080/tcp", "http")
		if err != nil {
			t.Fatal("resolve legacy Auth listener")
		}
		legacyEmail := "bad\u0085@example.test"
		replacementEmail := "bad\ufffd@example.test"
		legacy := scimDeltaProcessResource(t, request(legacyURL, http.MethodPost, scimPath+"/Users", directory.Token, scimType, "", map[string]any{
			"externalId": "legacy-email", "userName": "legacy-email@example.test", "active": true,
			"emails": []map[string]any{{"value": legacyEmail, "type": "work"}, {"value": replacementEmail, "type": "home"}},
		}, http.StatusCreated))
		if err := legacyProcess.Terminate(ctx); err != nil {
			t.Fatal("stop legacy Auth process")
		}
		legacyPath := scimPath + "/Users/" + legacy.ID
		legacyPatch := func(version string, operations []map[string]any, status int) publicProcessResponse {
			t.Helper()
			return request(principalURL, http.MethodPatch, legacyPath, directory.Token, scimType, version, map[string]any{
				"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": operations,
			}, status)
		}
		inactive := scimDeltaProcessResource(t, legacyPatch(legacy.Meta.Version, []map[string]any{
			{"op": "replace", "path": "active", "value": false},
		}, http.StatusOK))
		if inactive.Active || len(inactive.Emails) != 2 || inactive.Meta.Version == legacy.Meta.Version {
			t.Fatal("legacy email prevented user deactivation")
		}
		retained := scimDeltaProcessResource(t, request(peerURL, http.MethodPut, legacyPath, directory.Token, scimType, inactive.Meta.Version, map[string]any{
			"externalId": "legacy-email", "userName": "legacy-email@example.test", "displayName": "Legacy retained", "active": false,
			"emails": []map[string]any{{"value": legacyEmail, "type": "work"}, {"value": replacementEmail, "type": "home"}},
		}, http.StatusOK))
		if retained.Active || len(retained.Emails) != 2 || retained.Emails[0].Value != legacyEmail || retained.Emails[1].Value != replacementEmail {
			t.Fatal("PUT failed to retain existing legacy email values")
		}
		auditBefore := directoryAuditCount("scim.user.update")
		legacyPatch(retained.Meta.Version, []map[string]any{
			{"op": "replace", "path": "displayName", "value": "Must not commit"},
			{"op": "add", "path": "emails", "value": map[string]any{"value": legacyEmail, "type": "extra"}},
			{"op": "replace", "path": "active", "value": true},
		}, http.StatusBadRequest)
		legacyPatch(retained.Meta.Version, []map[string]any{
			{"op": "replace", "path": `emails[type eq "work"].value`, "value": "other\u0085@example.test"},
		}, http.StatusBadRequest)
		request(peerURL, http.MethodPut, legacyPath, directory.Token, scimType, retained.Meta.Version, map[string]any{
			"externalId": "legacy-email", "userName": "legacy-email@example.test", "active": false,
			"emails": []map[string]any{{"value": legacyEmail, "type": "work"}, {"value": legacyEmail, "type": "extra"}},
		}, http.StatusBadRequest)
		unchanged := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, legacyPath, directory.Token, "", "", nil, http.StatusOK))
		if unchanged.Meta != retained.Meta || unchanged.Active || len(unchanged.Emails) != 2 || directoryAuditCount("scim.user.update") != auditBefore {
			t.Fatal("rejected legacy email update changed state, version, or success audit")
		}
		changedType := scimDeltaProcessResource(t, legacyPatch(retained.Meta.Version, []map[string]any{
			{"op": "replace", "path": `emails[type eq "work"]`, "value": map[string]any{"type": "office", "display": "Legacy"}},
		}, http.StatusOK))
		repaired := scimDeltaProcessResource(t, legacyPatch(changedType.Meta.Version, []map[string]any{
			{"op": "remove", "path": `emails[type eq "office"]`},
			{"op": "replace", "path": `emails[type eq "home"].value`, "value": "repaired@example.test"},
		}, http.StatusOK))
		if repaired.Active || len(repaired.Emails) != 1 || repaired.Emails[0].Value != "repaired@example.test" {
			t.Fatal("legacy email removal and repair failed")
		}
		legacyPatch(repaired.Meta.Version, []map[string]any{
			{"op": "add", "path": "emails", "value": map[string]any{"value": legacyEmail, "type": "work"}},
		}, http.StatusBadRequest)
		filter := `emails.value eq "repaired@example.test"`
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := scimPath + "/Users"
			var body any
			if method == http.MethodGet {
				path += "?" + url.Values{"filter": {filter}}.Encode()
			} else {
				path += "/.search"
				body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": filter}
			}
			var page struct {
				Total     int                 `json:"totalResults"`
				Resources []scimDeltaResource `json:"Resources"`
			}
			result := request(peerURL, method, path, directory.Token, scimType, "", body, http.StatusOK)
			if err := json.Unmarshal(result.body, &page); err != nil || page.Total != 1 || len(page.Resources) != 1 || page.Resources[0].ID != legacy.ID {
				t.Fatal("repaired email was not searchable on the peer")
			}
		}
		request(principalURL, http.MethodDelete, legacyPath, directory.Token, "", repaired.Meta.Version, nil, http.StatusNoContent)
	} else {
		t.Log("legacy email upgrade requires EVENREL_TEST_LEGACY_AUTH_BINARY")
	}
	step(principalURL, admin, factor, "directories.create", map[string]any{
		"operation": "directories.create", "space_id": spaceID, "name": "Other workforce", "sso_connection_id": nil, "sso_identity_claim": nil,
	})
	otherDirectory := publicProcessData[struct {
		ID      string `json:"id"`
		Token   string `json:"token"`
		Version int64  `json:"version"`
	}](t, request(principalURL, http.MethodPost, spacePath+"/directories", admin, jsonType, "", map[string]string{"name": "Other workforce"}, http.StatusOK))
	if otherDirectory.ID == "" || otherDirectory.Token == "" || otherDirectory.ID == directory.ID || otherDirectory.Version < 1 {
		t.Fatal("second directory omitted independent credentials")
	}
	otherPath := "/scim/v2/" + otherDirectory.ID
	outsider := scimDeltaProcessResource(t, request(principalURL, http.MethodPost, otherPath+"/Users", otherDirectory.Token, scimType, "", map[string]any{
		"externalId": "outsider", "userName": "outsider@example.test", "displayName": "Covered Σ worker", "active": true,
		"emails": []map[string]string{{"value": "work@example.test", "type": "work"}},
	}, http.StatusCreated))
	if outsider.Title != "" {
		t.Fatal("an unassigned directory user received a title")
	}
	titleUserPath := scimPath + "/Users/" + covered.ID
	request(peerURL, http.MethodGet, otherPath+"/Users/"+covered.ID+"?attributes=title", otherDirectory.Token, "", "", nil, http.StatusNotFound)
	assertNotModified(peerURL, titleUserPath+"?attributes=title", directory.Token, covered.Meta.Version)
	projectedTitle := request(peerURL, http.MethodGet, titleUserPath+"?attributes=TiTle", directory.Token, "", "", nil, http.StatusOK)
	var titleOnly map[string]json.RawMessage
	if err := json.Unmarshal(projectedTitle.body, &titleOnly); err != nil || len(titleOnly) != 3 || string(titleOnly["title"]) != `"Staff Engineer"` || projectedTitle.etag != covered.Meta.Version {
		t.Fatal("the peer did not project the title and preserve the resource validator")
	}
	titleSearch := request(peerURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": `id eq "` + covered.ID + `"`,
		"attributes": []string{userSchema + ":title"},
	}, http.StatusOK)
	var titlePage struct {
		Total     int                 `json:"totalResults"`
		Resources []scimDeltaResource `json:"Resources"`
	}
	if err := json.Unmarshal(titleSearch.body, &titlePage); err != nil || titlePage.Total != 1 || len(titlePage.Resources) != 1 || titlePage.Resources[0].ID != covered.ID || titlePage.Resources[0].Title != covered.Title {
		t.Fatal("SCIM search did not return the directory user's requested title")
	}
	userSchemaPath := scimPath + "/Schemas/" + userSchema
	var schema struct {
		Attributes []struct {
			Name, Type, Mutability, Returned string
			Required, MultiValued, CaseExact bool
		} `json:"attributes"`
	}
	schemaResponse := request(peerURL, http.MethodGet, userSchemaPath, directory.Token, "", "", nil, http.StatusOK)
	if err := json.Unmarshal(schemaResponse.body, &schema); err != nil {
		t.Fatal("invalid SCIM User schema")
	}
	foundTitle := false
	for _, attribute := range schema.Attributes {
		if attribute.Name == "title" {
			foundTitle = attribute.Type == "string" && attribute.Mutability == "readWrite" && attribute.Returned == "default" &&
				!attribute.Required && !attribute.MultiValued && !attribute.CaseExact
		}
	}
	if !foundTitle {
		t.Fatal("SCIM User discovery did not advertise the optional title")
	}
	quotedName := `"back\\slash"@example.test`
	const quotedUserExternalID = `HR "Employee"\Case`
	quoted := provision("Users", map[string]any{
		"externalId": quotedUserExternalID, "userName": quotedName, "title": "Σ and K Director%_", "active": true,
	})
	const titleFilter = `title eq "ς AND k director%_"`
	quotedLiteral, err := json.Marshal(quotedName)
	if err != nil {
		t.Fatal("encode quoted username")
	}
	quotedFilter := userSchema + ":userName eq " + string(quotedLiteral)
	lookupQuoted := func(baseURL, directoryPath, credential, filter string, want int) {
		t.Helper()
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := directoryPath + "/Users"
			var body any
			if method == http.MethodGet {
				path += "?" + url.Values{"filter": {filter}}.Encode()
			} else {
				path += "/.search"
				body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": filter}
			}
			result := request(baseURL, method, path, credential, scimType, "", body, http.StatusOK)
			var page struct {
				Total     int                 `json:"totalResults"`
				Resources []scimDeltaResource `json:"Resources"`
			}
			if err := json.Unmarshal(result.body, &page); err != nil || page.Total != want || len(page.Resources) != want || want == 1 && page.Resources[0].ID != quoted.ID {
				t.Fatal("escaped SCIM filter returned the wrong directory users")
			}
		}
	}
	for _, baseURL := range []string{principalURL, peerURL} {
		lookupQuoted(baseURL, scimPath, directory.Token, quotedFilter+" and active eq true", 1)
		lookupQuoted(baseURL, scimPath, directory.Token, titleFilter+" and active eq true", 1)
	}
	lookupQuoted(peerURL, otherPath, otherDirectory.Token, quotedFilter, 0)
	lookupQuoted(peerURL, otherPath, otherDirectory.Token, titleFilter, 0)
	lookupQuoted(peerURL, scimPath, directory.Token, `title eq "ς AND k director"`, 0)
	request(peerURL, http.MethodGet, otherPath+"/Users?"+url.Values{"filter": {titleFilter}}.Encode(),
		directory.Token, "", "", nil, http.StatusUnauthorized)
	request(peerURL, http.MethodGet, scimPath+"/Groups?"+url.Values{"filter": {titleFilter}}.Encode(),
		directory.Token, "", "", nil, http.StatusBadRequest)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		path := scimPath + "/Users"
		var body any
		if method == http.MethodGet {
			path += "?" + url.Values{"filter": {titleFilter}, "count": {"0"}}.Encode()
		} else {
			path += "/.search"
			body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
				"filter": titleFilter, "count": 0}
		}
		result := request(peerURL, method, path, directory.Token, scimType, "", body, http.StatusOK)
		var page struct {
			Total     int               `json:"totalResults"`
			Resources []json.RawMessage `json:"Resources"`
		}
		if err := json.Unmarshal(result.body, &page); err != nil || page.Total != 1 || len(page.Resources) != 0 {
			t.Fatalf("%s title count did not report the match without returning a resource", method)
		}
	}
	request(peerURL, http.MethodGet, otherPath+"/Users?"+url.Values{"filter": {quotedFilter}}.Encode(), directory.Token, "", "", nil, http.StatusUnauthorized)
	request(principalURL, http.MethodGet, scimPath+"/Users?"+url.Values{"filter": {quotedFilter + " or active eq true"}}.Encode(), directory.Token, "", "", nil, http.StatusBadRequest)
	quotedExternalIDLiteral, err := json.Marshal(quotedUserExternalID)
	if err != nil {
		t.Fatal("encode user externalId literal")
	}
	quotedExternalIDFilter := "externalId eq " + string(quotedExternalIDLiteral)
	lookupQuoted(peerURL, scimPath, directory.Token, quotedExternalIDFilter, 1)
	quotedPath := scimPath + "/Users/" + quoted.ID
	assertNotModified(peerURL, quotedPath+"?attributes=userName", directory.Token, quoted.Meta.Version)
	quotedInactive := scimDeltaProcessResource(t, request(peerURL, http.MethodPatch, quotedPath, directory.Token, scimType, quoted.Meta.Version, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
	}, http.StatusOK))
	if quotedInactive.Active || quotedInactive.Meta.Version == quoted.Meta.Version {
		t.Fatal("quoted username could not be deactivated")
	}
	readChanged := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, quotedPath, directory.Token, "", "", nil, http.StatusOK, http.Header{"If-None-Match": {quoted.Meta.Version}}))
	if readChanged.ID != quoted.ID || readChanged.Meta.Version != quotedInactive.Meta.Version || readChanged.Active {
		t.Fatal("stale user validator hid directory deactivation")
	}
	lookupQuoted(principalURL, scimPath, directory.Token, quotedFilter+" and active eq false", 1)
	lookupQuoted(peerURL, scimPath, directory.Token, quotedFilter+" and active eq true", 0)
	lookupQuoted(principalURL, scimPath, directory.Token, titleFilter+" and active eq false", 1)
	lookupQuoted(peerURL, scimPath, directory.Token, titleFilter+" and active eq true", 0)
	request(principalURL, http.MethodDelete, quotedPath, directory.Token, "", quotedInactive.Meta.Version, nil, http.StatusNoContent)
	lookupQuoted(peerURL, scimPath, directory.Token, quotedFilter, 0)
	lookupQuoted(peerURL, scimPath, directory.Token, quotedExternalIDFilter, 0)
	lookupQuoted(peerURL, scimPath, directory.Token, titleFilter, 0)
	for _, foreignFilter := range []string{`emails.value eq "WORK@EXAMPLE.TEST"`, `displayName eq "COVERED ς WORKER"`,
		`emails.value eq "WORK@EXAMPLE.TEST" and active eq true`} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := otherPath + "/Users"
			var body any
			if method == http.MethodGet {
				path += "?" + url.Values{"filter": {foreignFilter}}.Encode()
			} else {
				path += "/.search"
				body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": foreignFilter}
			}
			result := request(principalURL, method, path, otherDirectory.Token, scimType, "", body, http.StatusOK)
			var page struct {
				Total     int                 `json:"totalResults"`
				Resources []scimDeltaResource `json:"Resources"`
			}
			if err := json.Unmarshal(result.body, &page); err != nil || page.Total != 1 || len(page.Resources) != 1 || page.Resources[0].ID != outsider.ID {
				t.Fatal("profile search exposed another directory or omitted its own user")
			}
			request(principalURL, method, path, directory.Token, scimType, "", body, http.StatusUnauthorized)
		}
	}
	request(peerURL, http.MethodGet, otherPath+"/Users/"+outsider.ID, otherDirectory.Token, "", "", nil, http.StatusOK)
	rotateRequest := map[string]any{"operation": "directories.update", "space_id": spaceID, "directory_id": otherDirectory.ID,
		"version": otherDirectory.Version, "name": "", "rotate_token": true, "sso_connection_id": nil, "sso_identity_claim": nil}
	step(principalURL, admin, factor, "directories.update", rotateRequest)
	rotated := publicProcessData[struct {
		Token   string `json:"token"`
		Version int64  `json:"version"`
	}](t, request(principalURL, http.MethodPatch, spacePath+"/directories/"+otherDirectory.ID, admin, jsonType,
		`W/"`+strconv.FormatInt(otherDirectory.Version, 10)+`"`, map[string]bool{"rotate_token": true}, http.StatusOK))
	if rotated.Token == "" || rotated.Token == otherDirectory.Token || rotated.Version <= otherDirectory.Version {
		t.Fatal("directory token rotation did not issue a new version and credential")
	}
	rotationAudit := request(peerURL, http.MethodGet, spacePath+"/audit-logs?"+url.Values{"action": {"directory.token.rotate"}}.Encode(), admin, "", "", nil, http.StatusOK)
	events := publicProcessData[[]struct {
		ResourceID string `json:"resource_id"`
		Outcome    string `json:"outcome"`
	}](t, rotationAudit)
	if len(events) != 1 || events[0].ResourceID != otherDirectory.ID || events[0].Outcome != "success" ||
		bytes.Contains(rotationAudit.body, []byte(otherDirectory.Token)) || bytes.Contains(rotationAudit.body, []byte(rotated.Token)) {
		t.Fatal("peer did not expose exactly one safe directory rotation audit event")
	}
	for _, base := range []string{principalURL, peerURL} {
		request(base, http.MethodGet, otherPath+"/Users/"+outsider.ID, otherDirectory.Token, "", "", nil, http.StatusUnauthorized, http.Header{"If-None-Match": {"*"}})
		request(base, http.MethodGet, otherPath+"/Users/"+outsider.ID, rotated.Token, "", "", nil, http.StatusOK)
	}
	otherDirectory.Token = rotated.Token
	otherUserPath := otherPath + "/Users/" + outsider.ID
	otherFullUser := map[string]any{"externalId": "outsider", "userName": outsider.UserName, "displayName": outsider.DisplayName,
		"active": true, "title": "Operations Director", "emails": []map[string]string{{"value": "work@example.test", "type": "work"}}}
	replacedTitle := scimDeltaProcessResource(t, request(peerURL, http.MethodPut, otherUserPath, otherDirectory.Token, scimType, outsider.Meta.Version, otherFullUser, http.StatusOK))
	if replacedTitle.Title != "Operations Director" {
		t.Fatal("SCIM full replacement lost the supplied title")
	}
	removedTitle := scimDeltaProcessResource(t, request(principalURL, http.MethodPatch, otherUserPath, otherDirectory.Token, scimType, replacedTitle.Meta.Version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "remove", "path": userSchema + ":TiTle"}},
	}, http.StatusOK))
	if removedTitle.Title != "" || removedTitle.Meta.Version == replacedTitle.Meta.Version {
		t.Fatal("SCIM title removal did not clear the attribute")
	}
	restoredTitle := scimDeltaProcessResource(t, request(peerURL, http.MethodPut, otherUserPath, otherDirectory.Token, scimType, removedTitle.Meta.Version, otherFullUser, http.StatusOK))
	delete(otherFullUser, "title")
	clearedTitle := scimDeltaProcessResource(t, request(peerURL, http.MethodPut, otherUserPath, otherDirectory.Token, scimType, restoredTitle.Meta.Version, otherFullUser, http.StatusOK))
	if clearedTitle.Title != "" || clearedTitle.Meta.Version == restoredTitle.Meta.Version {
		t.Fatal("SCIM full replacement did not clear the omitted title")
	}
	outsider = clearedTitle
	setOtherActive := func(base, version string, active bool, status int) publicProcessResponse {
		t.Helper()
		return request(base, http.MethodPatch, otherUserPath, otherDirectory.Token, scimType, version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "replace", "path": userSchema + ":active", "value": active}},
		}, status)
	}
	otherInactive := scimDeltaProcessResource(t, setOtherActive(principalURL, outsider.Meta.Version, false, http.StatusOK))
	peerInactive := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, otherUserPath, otherDirectory.Token, "", "", nil, http.StatusOK))
	if otherInactive.Active || peerInactive.Active || peerInactive.Meta.Version != otherInactive.Meta.Version {
		t.Fatal("peer did not observe the committed directory deactivation and version")
	}
	setOtherActive(peerURL, outsider.Meta.Version, true, http.StatusPreconditionFailed)
	otherActive := scimDeltaProcessResource(t, setOtherActive(peerURL, peerInactive.Meta.Version, true, http.StatusOK))
	primaryActive := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, otherUserPath, otherDirectory.Token, "", "", nil, http.StatusOK))
	if !otherActive.Active || !primaryActive.Active || primaryActive.Meta.Version != otherActive.Meta.Version {
		t.Fatal("primary did not observe the peer's committed reactivation and version")
	}
	userPath := scimPath + "/Users/" + covered.ID
	duplicateEmail := map[string]any{"op": "add", "path": "emails", "value": []map[string]any{{"value": "work@example.test", "type": "work", "primary": true}}}
	patchUser := func(version string, operations []map[string]any, status int) publicProcessResponse {
		t.Helper()
		return request(principalURL, http.MethodPatch, userPath, directory.Token, scimType, version, map[string]any{
			"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": operations,
		}, status)
	}
	beforeTitleUpdate := directoryAuditCount("scim.user.update")
	titlePatch := []map[string]any{{"op": "add", "value": map[string]string{"TITLE": "Principal Engineer"}}}
	promoted := scimDeltaProcessResource(t, patchUser(covered.Meta.Version, titlePatch, http.StatusOK))
	if promoted.Title != "Principal Engineer" || promoted.Meta.Version == covered.Meta.Version || directoryAuditCount("scim.user.update") != beforeTitleUpdate+1 {
		t.Fatal("SCIM title update did not persist a new version and exactly one audit event")
	}
	patchUser(covered.Meta.Version, titlePatch, http.StatusPreconditionFailed)
	repeatedTitle := scimDeltaProcessResource(t, patchUser(promoted.Meta.Version, titlePatch, http.StatusOK))
	if repeatedTitle.Meta != promoted.Meta || directoryAuditCount("scim.user.update") != beforeTitleUpdate+1 {
		t.Fatal("repeating the title update changed the version, timestamp or audit")
	}
	badTitlePatch := []map[string]any{
		{"op": "replace", "path": "displayName", "value": "Must not commit"},
		{"op": "replace", "path": "title", "value": "Bad\u0085title"},
		{"op": "replace", "path": userSchema + ":title", "value": "Overwrites invalid title"},
	}
	patchUser(promoted.Meta.Version, badTitlePatch, http.StatusBadRequest)
	verifiedTitle := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, userPath, directory.Token, "", "", nil, http.StatusOK))
	if verifiedTitle.Meta != promoted.Meta || verifiedTitle.Title != promoted.Title || verifiedTitle.DisplayName != promoted.DisplayName || directoryAuditCount("scim.user.update") != beforeTitleUpdate+1 {
		t.Fatal("a bad title operation partially committed or wrote a successful audit")
	}
	covered = promoted
	beforeInvalidUpdate := directoryAuditCount("scim.user.update")
	patchUser(covered.Meta.Version, []map[string]any{
		{"op": "replace", "path": "displayName", "value": "Must not commit"},
		{"op": "replace", "path": "userName", "value": "bad\x01@example.test"},
		{"op": "replace", "path": "active", "value": false},
	}, http.StatusBadRequest)
	patchUser(covered.Meta.Version, []map[string]any{
		{"op": "replace", "path": "displayName", "value": "Must not commit"},
		{"op": "replace", "path": `emails[type eq "work"].value`, "value": "bad\ufffd@example.test"},
		{"op": "replace", "path": "active", "value": false},
	}, http.StatusBadRequest)
	if directoryAuditCount("scim.user.update") != beforeInvalidUpdate {
		t.Fatal("a rejected username or email produced an update audit")
	}
	beforeValidUpdate := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, userPath, directory.Token, "", "", nil, http.StatusOK))
	if beforeValidUpdate.Meta != covered.Meta || beforeValidUpdate.UserName != covered.UserName || !beforeValidUpdate.Active {
		t.Fatal("a rejected control-character username changed the peer's resource")
	}
	lookupProfile := func(field, value string, present bool) {
		t.Helper()
		for _, attribute := range []string{field, "urn:ietf:params:scim:schemas:core:2.0:User:" + field} {
			filter := attribute + ` eq "` + value + `"`
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				path := scimPath + "/Users"
				var body any
				if method == http.MethodGet {
					path += "?" + url.Values{"filter": {filter}, "attributes": {"id"}}.Encode()
				} else {
					path += "/.search"
					body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": filter, "attributes": []string{"id"}}
				}
				response := request(principalURL, method, path, directory.Token, scimType, "", body, http.StatusOK,
					http.Header{"Idempotency-Key": {"lookup-email"}})
				var page struct {
					Total     int                 `json:"totalResults"`
					Resources []scimDeltaResource `json:"Resources"`
				}
				want := 0
				if present {
					want = 1
				}
				if err := json.Unmarshal(response.body, &page); err != nil || page.Total != want || len(page.Resources) != want || response.replayed ||
					present && page.Resources[0].ID != covered.ID {
					t.Fatal("running Auth returned incorrect current profile search results")
				}
			}
		}
	}
	lookupEmail := func(value string, present bool) { lookupProfile("emails.value", value, present) }
	lookupPhone := func(value string, present bool) { lookupProfile("phoneNumbers.value", value, present) }
	lookupDisplay := func(value string, present bool) { lookupProfile("displayName", value, present) }
	lookupEmail("WORK@EXAMPLE.TEST", true)
	lookupEmail("HOME@EXAMPLE.TEST", false)
	lookupPhone("TEL:+1-201-555-0123", true)
	lookupPhone("+1 202 555 0180", false)
	lookupDisplay("COVERED ς WORKER", true)
	lookupProfile("title", "STAFF ENGINEER", false)
	lookupProfile("title", "PRINCIPAL ENGINEER", true)
	repeated := scimDeltaProcessResource(t, patchUser(covered.Meta.Version, []map[string]any{duplicateEmail}, http.StatusOK))
	if covered.Meta.LastModified == "" || repeated.Meta != covered.Meta {
		t.Fatal("repeating an existing user email changed the resource metadata")
	}
	phone := map[string]any{"op": "add", "path": "phoneNumbers", "value": map[string]any{"value": "+1 202 555 0180", "type": "mobile", "primary": true}}
	withPhone := scimDeltaProcessResource(t, patchUser(covered.Meta.Version, []map[string]any{phone}, http.StatusOK))
	if withPhone.Meta.Version == covered.Meta.Version || len(withPhone.PhoneNumbers) != 2 || withPhone.PhoneNumbers[0].Primary || !withPhone.PhoneNumbers[1].Primary {
		t.Fatal("adding a phone did not update the directory profile and primary number")
	}
	lookupPhone("+1 202 555 0180", true)
	repeatedPhone := scimDeltaProcessResource(t, patchUser(withPhone.Meta.Version, []map[string]any{phone}, http.StatusOK))
	if repeatedPhone.Meta != withPhone.Meta {
		t.Fatal("repeating a phone did not preserve the resource metadata")
	}
	selectedPhone := map[string]any{"op": "replace", "path": userSchema + `:phoneNumbers[type eq "work"]`, "value": map[string]any{"display": "Office", "primary": true}}
	phoneChanged := scimDeltaProcessResource(t, patchUser(withPhone.Meta.Version, []map[string]any{selectedPhone}, http.StatusOK))
	if phoneChanged.Meta.Version == withPhone.Meta.Version || len(phoneChanged.PhoneNumbers) != 2 || !phoneChanged.PhoneNumbers[0].Primary || phoneChanged.PhoneNumbers[1].Primary {
		t.Fatal("filtered phone replacement did not switch the primary number")
	}
	phoneRetried := scimDeltaProcessResource(t, patchUser(phoneChanged.Meta.Version, []map[string]any{selectedPhone}, http.StatusOK))
	if phoneRetried.Meta != phoneChanged.Meta {
		t.Fatal("repeating a filtered phone replacement changed resource metadata")
	}
	contactFields := []map[string]any{
		{"op": "replace", "path": `emails[type eq "work"].display`, "value": "Work email"},
		{"op": "replace", "path": userSchema + `:phoneNumbers[type eq "work"].display`, "value": "Work phone"},
		{"op": "replace", "path": `phoneNumbers[type eq "mobile"].primary`, "value": true},
	}
	contactUpdated := scimDeltaProcessResource(t, patchUser(phoneChanged.Meta.Version, contactFields, http.StatusOK))
	if contactUpdated.Meta.Version == phoneChanged.Meta.Version || len(contactUpdated.Emails) != 1 || contactUpdated.Emails[0].Display != "Work email" ||
		len(contactUpdated.PhoneNumbers) != 2 || contactUpdated.PhoneNumbers[0].Display != "Work phone" || contactUpdated.PhoneNumbers[0].Primary || !contactUpdated.PhoneNumbers[1].Primary {
		t.Fatal("contact subattribute PATCH did not update the profile and primary phone")
	}
	contactRetried := scimDeltaProcessResource(t, patchUser(contactUpdated.Meta.Version, contactFields, http.StatusOK))
	if contactRetried.Meta != contactUpdated.Meta {
		t.Fatal("repeating a contact subattribute PATCH changed resource metadata")
	}
	patchUser(contactUpdated.Meta.Version, []map[string]any{
		{"op": "replace", "path": "displayName", "value": "Must roll back"},
		{"op": "replace", "path": `phoneNumbers[type eq "mobile"].primary`, "value": "invalid"},
	}, http.StatusBadRequest)
	peerContact := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, userPath, directory.Token, "", "", nil, http.StatusOK))
	if peerContact.Meta != contactUpdated.Meta || len(peerContact.PhoneNumbers) != 2 || !peerContact.PhoneNumbers[1].Primary || peerContact.Title != covered.Title {
		t.Fatal("rejected contact subattribute PATCH changed the peer's user or its retained title")
	}
	singleEmail := map[string]any{"op": "add", "path": "emails", "value": map[string]any{"value": "home@example.test", "type": "home", "primary": true}}
	request(principalURL, http.MethodPatch, userPath, "invalid-directory-token", scimType, contactUpdated.Meta.Version, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []map[string]any{singleEmail},
	}, http.StatusUnauthorized)
	added := scimDeltaProcessResource(t, patchUser(contactUpdated.Meta.Version, []map[string]any{singleEmail}, http.StatusOK))
	if added.Meta.Version == contactUpdated.Meta.Version || len(added.Emails) != 2 || added.Emails[0].Primary || !added.Emails[1].Primary || added.Emails[1].Value != "home@example.test" {
		t.Fatal("adding one email object did not update the profile and primary address")
	}
	lookupEmail("HOME@EXAMPLE.TEST", true)
	retried := scimDeltaProcessResource(t, patchUser(added.Meta.Version, []map[string]any{singleEmail}, http.StatusOK))
	if retried.Meta != added.Meta {
		t.Fatal("retrying a single email object changed the resource metadata")
	}
	selectedEmail := map[string]any{"op": "replace", "path": userSchema + `:emails[type eq "work"]`, "value": map[string]any{"display": "Office", "primary": true}}
	selected := scimDeltaProcessResource(t, patchUser(added.Meta.Version, []map[string]any{selectedEmail}, http.StatusOK))
	if selected.Meta.Version == added.Meta.Version || len(selected.Emails) != 2 || !selected.Emails[0].Primary || selected.Emails[1].Primary {
		t.Fatal("filtered email replacement did not switch the primary address")
	}
	unchanged := scimDeltaProcessResource(t, patchUser(selected.Meta.Version, []map[string]any{selectedEmail}, http.StatusOK))
	if unchanged.Meta != selected.Meta {
		t.Fatal("repeating a filtered email replacement changed resource metadata")
	}
	changed := scimDeltaProcessResource(t, patchUser(selected.Meta.Version, []map[string]any{
		duplicateEmail, {"op": "add", "path": strings.ToUpper(userSchema) + ":name.givenName", "value": "Ada"},
	}, http.StatusOK))
	if changed.Meta.Version == selected.Meta.Version || changed.Name["givenName"] != "Ada" {
		t.Fatal("a mixed user PATCH did not commit the new name")
	}
	patchUser(covered.Meta.Version, []map[string]any{duplicateEmail}, http.StatusPreconditionFailed)
	patchUser(changed.Meta.Version, []map[string]any{
		duplicateEmail, {"op": "replace", "path": `emails[type eq "missing"].value`, "value": "other@example.test"},
	}, http.StatusBadRequest)
	currentUser := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, userPath, directory.Token, "", "", nil, http.StatusOK))
	if currentUser.Meta != changed.Meta || currentUser.Name["givenName"] != "Ada" {
		t.Fatal("rejected user PATCH changed the resource")
	}
	patchUser(changed.Meta.Version, []map[string]any{
		{"op": "replace", "path": userSchema + ":displayName", "value": "Must roll back"},
		{"op": "replace", "path": groupSchema + ":displayName", "value": "Wrong schema"},
	}, http.StatusBadRequest)
	unchangedUser := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, userPath, directory.Token, "", "", nil, http.StatusOK))
	if unchangedUser.Meta != changed.Meta || unchangedUser.Name["givenName"] != "Ada" {
		t.Fatal("cross-schema PATCH changed the user on the peer")
	}
	patchUser(changed.Meta.Version, []map[string]any{
		{"op": "replace", "path": `emails[type eq "home"].value`, "value": "new-home@example.test"},
		{"op": "replace", "path": "displayName", "value": "Renamed Σ worker"},
	}, http.StatusOK)
	lookupEmail("HOME@EXAMPLE.TEST", false)
	lookupEmail("NEW-HOME@EXAMPLE.TEST", true)
	lookupDisplay("COVERED ς WORKER", false)
	lookupDisplay("RENAMED ς WORKER", true)
	uncovered := provision("Users", map[string]any{"externalId": "uncovered", "userName": "uncovered@example.test", "displayName": "Uncovered worker", "active": true})
	manualOnly := provision("Users", map[string]any{"externalId": "manual-only", "userName": "manual-only@example.test", "displayName": "Manual worker", "active": true})
	const quotedGroupExternalID = `HR "Team"\Case`
	first := provision("Groups", map[string]string{"externalId": quotedGroupExternalID, "displayName": "First Σ team"})
	assertNotModified(peerURL, scimPath+"/Groups/"+first.ID+"?attributes=displayName", directory.Token, first.Meta.Version)
	second := provision("Groups", map[string]string{"externalId": "second", "displayName": "Second team"})
	groupCreated := request(principalURL, http.MethodPost, scimPath+"/Groups?attributes=displayName", directory.Token, scimType, "",
		map[string]string{"externalId": "target", "displayName": "Target team"}, http.StatusCreated)
	var group scimDeltaResource
	var projectedCreated map[string]json.RawMessage
	if err := json.Unmarshal(groupCreated.body, &group); err != nil || group.ID == "" || groupCreated.etag == "" || groupCreated.location == "" {
		t.Fatal("projected group creation omitted the ID or metadata headers")
	}
	if err := json.Unmarshal(groupCreated.body, &projectedCreated); err != nil || len(projectedCreated) != 3 || string(projectedCreated["displayName"]) != `"Target team"` {
		t.Fatal("projected group creation exposed fields outside the selection")
	}
	group.Meta.Version = groupCreated.etag
	lookupID := func(kind, id string, active bool) {
		t.Helper()
		schema := "urn:ietf:params:scim:schemas:core:2.0:User"
		if kind == "Groups" {
			schema = "urn:ietf:params:scim:schemas:core:2.0:Group"
		}
		for _, attribute := range []string{"id", schema + ":id"} {
			filter := attribute + ` eq "` + id + `"`
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				path := scimPath + "/" + kind
				var body any
				if method == http.MethodGet {
					path += "?" + url.Values{"filter": {filter}}.Encode()
				} else {
					path += "/.search"
					body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": filter}
				}
				response := request(principalURL, method, path, directory.Token, scimType, "", body, http.StatusOK,
					http.Header{"Idempotency-Key": {"lookup-" + kind}})
				var page struct {
					Total     int                 `json:"totalResults"`
					Resources []scimDeltaResource `json:"Resources"`
				}
				if err := json.Unmarshal(response.body, &page); err != nil || page.Total != 1 || len(page.Resources) != 1 || page.Resources[0].ID != id || page.Resources[0].Meta.Version == "" || response.replayed || (kind == "Users" && page.Resources[0].Active != active) {
					t.Fatal("running Auth process did not return the requested directory resource and version")
				}
			}
		}
	}
	lookupID("Users", covered.ID, true)
	lookupID("Groups", group.ID, false)
	request(principalURL, http.MethodPost, scimPath+"/Users/.search", "invalid-directory-token", scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": `id eq "` + covered.ID + `"`,
	}, http.StatusUnauthorized, http.Header{"Idempotency-Key": {"lookup-Users"}})
	request(principalURL, http.MethodPost, "/scim/v2/dir_other/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": `id eq "` + covered.ID + `"`,
	}, http.StatusUnauthorized, http.Header{"Idempotency-Key": {"lookup-Users"}})
	addToGroup := func(target scimDeltaResource, userID string) {
		t.Helper()
		request(principalURL, http.MethodPatch, scimPath+"/Groups/"+target.ID, directory.Token, scimType, target.Meta.Version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "add", "path": groupSchema + ":members", "value": []map[string]string{{"value": userID, "$ref": "Users/" + userID}}}},
		}, http.StatusOK)
	}
	// A single group changes the member's authorization position. With two
	// existing groups, both snapshots use the Space position being compared.
	addToGroup(first, covered.ID)
	addToGroup(second, covered.ID)
	lookupFiltered := func(collection, filter string, expected ...string) {
		t.Helper()
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := scimPath + "/" + collection
			var body any
			if method == http.MethodGet {
				path += "?" + url.Values{"filter": {filter}, "attributes": {"id"}}.Encode()
			} else {
				path += "/.search"
				body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
					"filter": filter, "attributes": []string{"id"}}
			}
			result := request(principalURL, method, path, directory.Token, scimType, "", body, http.StatusOK,
				http.Header{"Idempotency-Key": {"lookup-conjunction"}})
			var page struct {
				Total     int                          `json:"totalResults"`
				Resources []map[string]json.RawMessage `json:"Resources"`
			}
			if err := json.Unmarshal(result.body, &page); err != nil || result.replayed || page.Total != len(expected) || len(page.Resources) != len(expected) {
				t.Fatalf("%s %s filter %q returned %d matching resources, want %d", method, collection, filter, page.Total, len(expected))
			}
			want := make(map[string]bool, len(expected))
			for _, id := range expected {
				want[id] = true
			}
			for _, resource := range page.Resources {
				var id string
				if err := json.Unmarshal(resource["id"], &id); err != nil || !want[id] || len(resource) != 2 {
					t.Fatal("running Auth returned an unexpected resource or unselected fields")
				}
				delete(want, id)
			}
			if len(want) != 0 {
				t.Fatal("running Auth omitted a matching directory resource")
			}
		}
	}
	lookupRelated := func(collection, attribute, resourceID string, expected ...string) {
		t.Helper()
		lookupFiltered(collection, attribute+` eq "`+resourceID+`"`, expected...)
	}
	groupExternalIDLiteral, err := json.Marshal(quotedGroupExternalID)
	if err != nil {
		t.Fatal("encode group externalId literal")
	}
	lookupFiltered("Groups", "externalId eq "+string(groupExternalIDLiteral), first.ID)
	lookupRelated("Groups", "members.value", covered.ID, first.ID, second.ID)
	lookupRelated("Users", "groups.value", first.ID, covered.ID)
	lookupFiltered("Groups", groupSchema+`:members pr and id eq "`+first.ID+`"`, first.ID)
	lookupFiltered("Groups", `members.value pr and id eq "`+group.ID+`"`)
	lookupFiltered("Users", userSchema+`:name.givenName pr and title pr and groups pr and id eq "`+covered.ID+`"`, covered.ID)
	lookupFiltered("Groups", `displayName eq "FIRST ς TEAM"`, first.ID)
	lookupFiltered("Groups", `members[value eq "`+covered.ID+`"]`, first.ID, second.ID)
	lookupFiltered("Users", `groups[value eq "`+first.ID+`"]`, covered.ID)
	lookupFiltered("Groups", `displayName co "ς TE"`, first.ID)
	lookupFiltered("Users", `displayName co "ς WO"`, covered.ID)
	lookupFiltered("Users", `displayName sw "RENAMED ς" and active eq true`, covered.ID)
	lookupFiltered("Groups", `displayName ew "ς TEAM"`, first.ID)
	lookupRelated("Groups", "urn:ietf:params:scim:schemas:core:2.0:Group:members.value", covered.ID, first.ID, second.ID)
	lookupRelated("Users", "urn:ietf:params:scim:schemas:core:2.0:User:groups.value", first.ID, covered.ID)
	lookupFiltered("Users", `groups.value eq "`+first.ID+`" and emails.value eq "NEW-HOME@EXAMPLE.TEST" and active eq true`, covered.ID)
	lookupFiltered("Groups", `members.value eq "`+covered.ID+`" and id eq "`+first.ID+`"`, first.ID)
	lookupFiltered("Users", `id eq "`+covered.ID+`" and emails.value pr and phoneNumbers.value pr`, covered.ID)
	lookupFiltered("Users", `phoneNumbers.value eq "TEL:+1-201-555-0123" and active eq true`, covered.ID)
	lookupFiltered("Users", `emails.type eq "WORK" and phoneNumbers.type eq "MOBILE"`, covered.ID)
	lookupFiltered("Users", `emails[type eq "work" and value eq "work@example.test"]`, covered.ID)
	lookupFiltered("Users", `emails[type eq "work" and value eq "new-home@example.test"]`)
	lookupFiltered("Users", `phoneNumbers[type eq "mobile" and value eq "+1 202 555 0180"]`, covered.ID)
	uncoveredPresence := userSchema + `:phoneNumbers.value pr and id eq "` + uncovered.ID + `"`
	uncoveredTypePresence := userSchema + `:phoneNumbers.type pr and id eq "` + uncovered.ID + `"`
	uncoveredNumber := userSchema + `:phoneNumbers.value eq "+1 202 555 0199" and id eq "` + uncovered.ID + `"`
	uncoveredType := userSchema + `:phoneNumbers.type eq "work" and id eq "` + uncovered.ID + `"`
	uncoveredValuePath := userSchema + `:phoneNumbers[type eq "work" and value eq "+1 202 555 0199"] and id eq "` + uncovered.ID + `"`
	lookupFiltered("Users", uncoveredPresence)
	lookupFiltered("Users", uncoveredTypePresence)
	lookupFiltered("Users", uncoveredNumber)
	lookupFiltered("Users", uncoveredType)
	lookupFiltered("Users", uncoveredValuePath)
	uncoveredPath := scimPath + "/Users/" + uncovered.ID
	uncoveredWithPhone := scimDeltaProcessResource(t, request(peerURL, http.MethodPatch, uncoveredPath, directory.Token, scimType, uncovered.Meta.Version, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "add", "path": "phoneNumbers", "value": map[string]string{
			"value": "+1 202 555 0199", "type": "work",
		}}},
	}, http.StatusOK))
	lookupFiltered("Users", uncoveredPresence, uncovered.ID)
	lookupFiltered("Users", uncoveredTypePresence, uncovered.ID)
	lookupFiltered("Users", uncoveredNumber, uncovered.ID)
	lookupFiltered("Users", uncoveredType, uncovered.ID)
	lookupFiltered("Users", uncoveredValuePath, uncovered.ID)
	uncovered = scimDeltaProcessResource(t, request(peerURL, http.MethodPatch, uncoveredPath, directory.Token, scimType, uncoveredWithPhone.Meta.Version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "remove", "path": "phoneNumbers"}},
	}, http.StatusOK))
	lookupFiltered("Users", uncoveredPresence)
	lookupFiltered("Users", uncoveredTypePresence)
	lookupFiltered("Users", uncoveredNumber)
	lookupFiltered("Users", uncoveredType)
	lookupFiltered("Users", uncoveredValuePath)
	request(principalURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `active eq true and active eq false`,
	}, http.StatusBadRequest)
	request(principalURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `urn:ietf:params:scim:schemas:core:2.0:Group:id eq "` + covered.ID + `"`,
	}, http.StatusBadRequest)
	coveredBefore := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, scimPath+"/Users/"+covered.ID, directory.Token, "", "", nil, http.StatusOK))
	if len(coveredBefore.Groups) != 2 {
		t.Fatal("covered employee did not have both initial directory memberships")
	}
	members := publicProcessData[[]struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}](t, request(principalURL, http.MethodGet, spacePath+"/members?type=human", admin, "", "", nil, http.StatusOK))
	var manualMember, uncoveredMember string
	for _, member := range members {
		if member.Name == "Manual worker" {
			manualMember = member.ID
		}
		if member.Name == "Uncovered worker" {
			uncoveredMember = member.ID
		}
	}
	if anchor.ID == "" || manualMember == "" || uncoveredMember == "" {
		t.Fatal("public interfaces did not expose the anchor and test members")
	}
	step(principalURL, admin, factor, "directory_groups.list", map[string]string{
		"operation": "directory_groups.list", "space_id": spaceID, "directory_id": directory.ID, "cursor": "", "limit": "50",
	})
	mappings := publicProcessData[[]struct {
		ID      string `json:"id"`
		GroupID string `json:"group_id"`
	}](t, request(principalURL, http.MethodGet, spacePath+"/directories/"+directory.ID+"/groups", admin, "", "", nil, http.StatusOK))
	var nativeGroupID, firstGroupID string
	for _, mapping := range mappings {
		if mapping.ID == group.ID {
			nativeGroupID = mapping.GroupID
		}
		if mapping.ID == first.ID {
			firstGroupID = mapping.GroupID
		}
	}
	if nativeGroupID == "" || firstGroupID == "" {
		t.Fatal("public directory group mapping omitted a native group")
	}
	firstMembers := publicProcessData[[]struct {
		ID string `json:"id"`
	}](t, request(principalURL, http.MethodGet, spacePath+"/groups/"+firstGroupID+"/members", admin, "", "", nil, http.StatusOK))
	if len(firstMembers) != 1 || firstMembers[0].ID == "" {
		t.Fatal("the first directory group did not expose exactly one synchronized member")
	}
	coveredMember := firstMembers[0].ID
	nativeMembers := spacePath + "/groups/" + nativeGroupID + "/members"
	request(principalURL, http.MethodPut, nativeMembers+"/"+manualMember, admin, "", "", nil, http.StatusOK)
	addedManually := publicProcessData[[]struct {
		ID string `json:"id"`
	}](t, request(principalURL, http.MethodGet, nativeMembers, admin, "", "", nil, http.StatusOK))
	if len(addedManually) != 1 || addedManually[0].ID != manualMember {
		t.Fatal("the public group API did not record the manual membership")
	}
	lookupRelated("Groups", "members.value", manualOnly.ID)
	lookupFiltered("Groups", `members[value eq "`+manualOnly.ID+`"]`)
	lookupRelated("Users", "groups.value", group.ID)
	const permission = "auth.audit:read"
	request(principalURL, http.MethodPost, spacePath+"/grants", admin, jsonType, "", map[string]any{
		"grantee": map[string]string{"member_id": coveredMember}, "permissions": []string{permission}, "scope": "space",
	}, http.StatusOK)
	role := publicProcessData[struct {
		ID string `json:"id"`
	}](t, request(principalURL, http.MethodPost, spacePath+"/roles", admin, jsonType, "", map[string]any{
		"name": "Scoped audit", "permissions": []string{permission},
	}, http.StatusOK))
	if role.ID == "" {
		t.Fatal("role creation omitted its ID")
	}
	step(principalURL, admin, factor, "directory_groups.grants.create", map[string]string{
		"operation": "directory_groups.grants.create", "space_id": spaceID, "directory_id": directory.ID,
		"directory_group_id": group.ID, "role_id": role.ID, "scope": "group", "anchor_space_id": "", "anchor_group_id": anchor.ID,
	})
	request(principalURL, http.MethodPost, spacePath+"/directories/"+directory.ID+"/groups/"+group.ID+"/grants", admin, jsonType, "", map[string]string{
		"role_id": role.ID, "scope": "group", "anchor_group_id": anchor.ID,
	}, http.StatusOK)
	boundUser := func(memberID string) string {
		t.Helper()
		bindings := publicProcessData[[]struct {
			UserID string `json:"user_id"`
			Status string `json:"status"`
		}](t, request(principalURL, http.MethodGet, spacePath+"/members/"+memberID+"/users", admin, "", "", nil, http.StatusOK))
		if len(bindings) != 1 || bindings[0].UserID == "" || bindings[0].Status != "active" {
			t.Fatal("test member did not have one active account binding")
		}
		return bindings[0].UserID
	}
	uncoveredUser, manualUser := boundUser(uncoveredMember), boundUser(manualMember)
	checkBody := func(memberID, userID string) map[string]any {
		return map[string]any{
			"subject": map[string]string{"member_id": memberID, "user_id": userID}, "action": permission,
			"resource": map[string]string{"type": "group", "id": anchor.ID, "space_id": spaceID, "group_id": anchor.ID},
		}
	}
	checkAccess := func(base, memberID, userID, want string) {
		t.Helper()
		decision := publicProcessData[struct {
			Decision string `json:"decision"`
			DenyCode string `json:"deny_code"`
		}](t, request(base, http.MethodPost, "/server/v1/authz/check", serverKey, jsonType, "", checkBody(memberID, userID), http.StatusOK))
		if decision.Decision != want {
			t.Fatalf("cross-process directory authorization = %s (%s), want %s", decision.Decision, decision.DenyCode, want)
		}
	}
	keyedDecision := request(serverURL, http.MethodPost, "/server/v1/authz/check", serverKey, jsonType, "", checkBody(manualMember, manualUser), http.StatusBadRequest,
		http.Header{"Idempotency-Key": {"directory-authorization"}})
	if keyedDecision.replayed || !strings.Contains(string(keyedDecision.body), `"VALIDATION_FAILED"`) {
		t.Fatal("authorization did not reject a replay key before producing a decision")
	}
	for _, base := range []string{serverURL, peerServerURL} {
		checkAccess(base, uncoveredMember, uncoveredUser, "deny")
		checkAccess(base, manualMember, manualUser, "allow")
	}
	request(peerServerURL, http.MethodPost, "/server/v1/authz/check", serverKey, jsonType, "", checkBody(uncoveredMember, manualUser), http.StatusNotFound)
	groupWithUncovered := scimDeltaProcessResource(t, request(principalURL, http.MethodPatch, scimPath+"/Groups/"+group.ID, directory.Token, scimType, group.Meta.Version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "add", "path": "members", "value": []map[string]string{{"value": uncovered.ID}}}},
	}, http.StatusOK))
	for _, base := range []string{serverURL, peerServerURL} {
		checkAccess(base, uncoveredMember, uncoveredUser, "allow")
	}
	removeUncovered := map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "remove", "path": `members[value eq "` + uncovered.ID + `"]`}},
	}
	request(peerURL, http.MethodPatch, scimPath+"/Groups/"+group.ID, directory.Token, scimType, group.Meta.Version, removeUncovered, http.StatusPreconditionFailed)
	checkAccess(serverURL, uncoveredMember, uncoveredUser, "allow")
	const removalRequestID = "req_directory_member_access_removal"
	group = scimDeltaProcessResource(t, request(peerURL, http.MethodPatch, scimPath+"/Groups/"+group.ID, directory.Token, scimType, groupWithUncovered.Meta.Version, removeUncovered, http.StatusOK,
		http.Header{"X-Request-Id": {removalRequestID}}))
	for _, base := range []string{serverURL, peerServerURL} {
		checkAccess(base, uncoveredMember, uncoveredUser, "deny")
		checkAccess(base, manualMember, manualUser, "allow")
	}
	uncovered = scimDeltaProcessResource(t, request(principalURL, http.MethodGet, scimPath+"/Users/"+uncovered.ID, directory.Token, "", "", nil, http.StatusOK))
	removalAudit := url.Values{"action": {"scim.group.update"}, "request_id": {removalRequestID}}
	removalEvents := publicProcessData[[]struct {
		ActorID    string `json:"actor_id"`
		ResourceID string `json:"resource_id"`
		Action     string `json:"action"`
		Outcome    string `json:"outcome"`
	}](t, request(principalURL, http.MethodGet, spacePath+"/audit-logs?"+removalAudit.Encode(), admin, "", "", nil, http.StatusOK))
	if len(removalEvents) != 1 || removalEvents[0].ActorID != directory.ID || removalEvents[0].ResourceID != group.ID || removalEvents[0].Action != "scim.group.update" || removalEvents[0].Outcome != "success" {
		t.Fatal("directory membership removal did not leave its scoped audit event")
	}
	memberPath := spacePath + "/members/" + coveredMember
	type memberBinding struct {
		UserID    string `json:"user_id"`
		Status    string `json:"status"`
		ExpiresAt string `json:"expires_at"`
	}
	bindings := func() []memberBinding {
		t.Helper()
		return publicProcessData[[]memberBinding](t, request(peerURL, http.MethodGet, memberPath+"/users", admin, "", "", nil, http.StatusOK))
	}
	initialBindings := bindings()
	if len(initialBindings) != 1 || initialBindings[0].UserID == "" || initialBindings[0].Status != "active" {
		t.Fatal("the provisioned employee did not have one active binding")
	}
	workerID := initialBindings[0].UserID
	inactive := scimDeltaProcessResource(t, patchUser(coveredBefore.Meta.Version, []map[string]any{{"op": "replace", "path": "active", "value": false}}, http.StatusOK))
	if inactive.Active || inactive.Meta.Version == coveredBefore.Meta.Version {
		t.Fatal("SCIM deactivation did not update the employee")
	}
	lookupEmail("NEW-HOME@EXAMPLE.TEST", true)
	lookupDisplay("RENAMED ς WORKER", true)
	lookupID("Users", covered.ID, false)
	lookupRelated("Groups", "members.value", covered.ID, first.ID, second.ID)
	lookupRelated("Users", "groups.value", first.ID, covered.ID)
	lookupFiltered("Users", `groups.value eq "`+first.ID+`" and active eq true`)
	lookupFiltered("Users", `groups.value eq "`+first.ID+`" and active eq false`, covered.ID)
	lookupFiltered("Users", `groups.value pr and active pr and id eq "`+covered.ID+`"`, covered.ID)
	step(principalURL, admin, factor, "members.bindings.create", map[string]string{"space_id": spaceID, "member_id": coveredMember, "user_id": workerID})
	request(principalURL, http.MethodPost, memberPath+"/users", admin, jsonType, "", map[string]string{"user_id": workerID}, http.StatusOK)
	repeatedOffboarding := scimDeltaProcessResource(t, patchUser(inactive.Meta.Version, []map[string]any{{"op": "replace", "path": "active", "value": false}}, http.StatusOK))
	afterOffboarding := bindings()
	if repeatedOffboarding.Meta != inactive.Meta || repeatedOffboarding.Active || len(afterOffboarding) != 1 || afterOffboarding[0].Status != "revoked" {
		t.Fatal("repeated offboarding did not revoke the restored binding while preserving the SCIM version")
	}
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	bindingExpiry := expiry.In(time.FixedZone("fixture", 8*60*60)).Format(time.RFC3339Nano)
	step(principalURL, admin, factor, "members.bindings.create", map[string]string{
		"space_id": spaceID, "member_id": coveredMember, "user_id": workerID, "expires_at": bindingExpiry,
	})
	request(principalURL, http.MethodPost, memberPath+"/users", admin, jsonType, "", map[string]string{"user_id": workerID, "expires_at": bindingExpiry}, http.StatusOK)
	restoredBinding := memberBinding{UserID: workerID, Status: "active", ExpiresAt: expiry.Format(time.RFC3339Nano)}
	if got := bindings(); len(got) != 1 || got[0] != restoredBinding {
		t.Fatal("the peer did not observe the administrator's time-limited binding")
	}
	step(principalURL, admin, factor, "assignment_rights.list", map[string]string{"space_id": spaceID})
	rights := publicProcessData[[]struct {
		ID     string `json:"id"`
		Holder string `json:"holder_member_id"`
		Source string `json:"source"`
	}](t, request(principalURL, http.MethodGet, spacePath+"/assign-rights", admin, "", "", nil, http.StatusOK))
	var rightID string
	for _, right := range rights {
		if right.Holder == account.memberID && right.Source == "system" {
			if rightID != "" {
				t.Fatal("administrator has more than one system assignment right")
			}
			rightID = right.ID
		}
	}
	if rightID == "" {
		t.Fatal("administrator assignment right was not publicly discoverable")
	}
	step(principalURL, admin, factor, "assignment_rights.revoke", map[string]string{"space_id": spaceID, "assignment_right_id": rightID})
	request(principalURL, http.MethodDelete, spacePath+"/assign-rights/"+rightID, admin, "", "", nil, http.StatusOK)
	restored := scimDeltaProcessResource(t, patchUser(inactive.Meta.Version, []map[string]any{{"op": "replace", "path": "active", "value": true}}, http.StatusOK))
	remaining := bindings()
	if !restored.Active || restored.Meta.Version == inactive.Meta.Version || len(remaining) != 1 || remaining[0] != restoredBinding {
		t.Fatal("reactivation did not preserve the administrator's binding and expiry")
	}
	lookupID("Users", covered.ID, true)
	patch := func(version, userID string, expected int) publicProcessResponse {
		t.Helper()
		return request(principalURL, http.MethodPatch, scimPath+"/Groups/"+group.ID, directory.Token, scimType, version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "add", "path": "members", "value": []map[string]string{{"value": userID}}}},
		}, expected)
	}
	updated := scimDeltaProcessResource(t, patch(group.Meta.Version, covered.ID, http.StatusOK))
	coveredReference := scimPath + "/Users/" + covered.ID
	if updated.Meta.Version == group.Meta.Version || len(updated.Members) != 1 || updated.Members[0].Value != covered.ID || updated.Members[0].Reference != coveredReference {
		t.Fatal("covered synchronization did not commit exactly the intended membership")
	}
	if referenced := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, coveredReference, directory.Token, "", "", nil, http.StatusOK)); referenced.ID != covered.ID {
		t.Fatal("group member reference did not resolve to its directory user")
	}
	request(principalURL, http.MethodPatch, scimPath+"/Groups/"+group.ID, directory.Token, scimType, updated.Meta.Version, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "add", "path": "members", "value": map[string]string{
			"value": covered.ID, "$ref": scimPath + "/Users/" + uncovered.ID,
		}}},
	}, http.StatusBadRequest)
	unchangedGroup := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, scimPath+"/Groups/"+group.ID, directory.Token, "", "", nil, http.StatusOK))
	if unchangedGroup.Meta.Version != updated.Meta.Version || len(unchangedGroup.Members) != 1 || unchangedGroup.Members[0].Value != covered.ID {
		t.Fatal("a conflicting member reference changed the group")
	}
	lookupRelated("Groups", "members.value", covered.ID, first.ID, second.ID, group.ID)
	lookupRelated("Users", "groups.value", group.ID, covered.ID)
	lookupFiltered("Groups", `members.value eq "`+covered.ID+`" and id eq "`+group.ID+`"`, group.ID)
	lookupFiltered("Groups", `members.value pr and id eq "`+group.ID+`"`, group.ID)
	coveredAfter := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, scimPath+"/Users/"+covered.ID, directory.Token, "", "", nil, http.StatusOK))
	if coveredAfter.Meta.Version == coveredBefore.Meta.Version || len(coveredAfter.Groups) != 3 {
		t.Fatal("covered employee did not record the directory membership and new version")
	}
	foundTarget := false
	for _, membership := range coveredAfter.Groups {
		foundTarget = foundTarget || membership.Value == group.ID
	}
	if !foundTarget {
		t.Fatal("covered employee did not reference the target directory group")
	}
	denied := patch(updated.Meta.Version, uncovered.ID, http.StatusForbidden)
	var denial struct {
		Detail string `json:"detail"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(denied.body, &denial); err != nil || denial.Status != "403" || denial.Detail != "The grant exceeds the administrator's assignment rights." {
		t.Fatal("new authority was not denied by the configurator's assignment-right check")
	}
	current := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, scimPath+"/Groups/"+group.ID, directory.Token, "", "", nil, http.StatusOK))
	if current.Meta.Version != updated.Meta.Version || len(current.Members) != 1 || current.Members[0].Value != covered.ID {
		t.Fatal("denied new authority changed the group version or memberships")
	}
	uncoveredAfter := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, scimPath+"/Users/"+uncovered.ID, directory.Token, "", "", nil, http.StatusOK))
	if uncoveredAfter.Meta.Version != uncovered.Meta.Version || len(uncoveredAfter.Groups) != 0 {
		t.Fatal("denied new authority changed the uncovered employee")
	}
	lookupRelated("Groups", "members.value", uncovered.ID)
	projection := url.Values{"attributes": {"displayName,meta.version"}}
	groupDetail := request(principalURL, http.MethodGet, scimPath+"/Groups/"+group.ID+"?"+projection.Encode(), directory.Token, "", "", nil, http.StatusOK)
	var projected map[string]json.RawMessage
	if err := json.Unmarshal(groupDetail.body, &projected); err != nil || len(projected) != 4 || projected["members"] != nil || projected["externalId"] != nil ||
		groupDetail.etag != updated.Meta.Version || groupDetail.location != groupCreated.location {
		t.Fatal("running Auth group detail exposed unselected fields or lost version headers")
	}
	projection.Set("filter", `id eq "`+group.ID+`"`)
	groupList := request(principalURL, http.MethodGet, scimPath+"/Groups?"+projection.Encode(), directory.Token, "", "", nil, http.StatusOK)
	var projectedPage struct {
		Total     int                          `json:"totalResults"`
		Resources []map[string]json.RawMessage `json:"Resources"`
	}
	if err := json.Unmarshal(groupList.body, &projectedPage); err != nil || projectedPage.Total != 1 || len(projectedPage.Resources) != 1 ||
		len(projectedPage.Resources[0]) != 4 || projectedPage.Resources[0]["members"] != nil || projectedPage.Resources[0]["externalId"] != nil {
		t.Fatal("running Auth group list did not apply the requested projection")
	}
	groupPatch := request(principalURL, http.MethodPatch, scimPath+"/Groups/"+group.ID+"?attributes=displayName", directory.Token, scimType, updated.Meta.Version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": groupSchema + ":displayName", "value": "Renamed target"}},
	}, http.StatusOK)
	projected = nil
	if err := json.Unmarshal(groupPatch.body, &projected); err != nil || len(projected) != 3 || string(projected["displayName"]) != `"Renamed target"` ||
		groupPatch.etag == "" || groupPatch.etag == updated.Meta.Version || groupPatch.location != groupCreated.location {
		t.Fatal("running Auth group PATCH lost its version or exposed unselected fields")
	}
	removed := request(principalURL, http.MethodPatch, scimPath+"/Groups/"+group.ID+"?attributes=id", directory.Token, scimType, groupPatch.etag, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "remove", "path": groupSchema + `:members[value eq "` + covered.ID + `"]`}},
	}, http.StatusOK)
	if removed.etag == "" || removed.etag == groupPatch.etag {
		t.Fatal("removing the directory member did not update the group version")
	}
	lookupRelated("Groups", "members.value", covered.ID, first.ID, second.ID)
	lookupRelated("Users", "groups.value", group.ID)
	lookupFiltered("Groups", `members.value eq "`+covered.ID+`" and id eq "`+group.ID+`"`)
	lookupFiltered("Groups", `members[value eq "`+covered.ID+`"] and id eq "`+group.ID+`"`)
	lookupFiltered("Users", `groups[value eq "`+group.ID+`"]`)
	lookupFiltered("Users", `groups.value eq "`+group.ID+`" and active eq true`)
	remainingManual := publicProcessData[[]struct {
		ID string `json:"id"`
	}](t, request(principalURL, http.MethodGet, nativeMembers, admin, "", "", nil, http.StatusOK))
	if len(remainingManual) != 1 || remainingManual[0].ID != manualMember {
		t.Fatal("removing the directory member changed the manual membership")
	}
	availability := publicProcessData[struct {
		Tokens userTokens `json:"tokens"`
	}](t, request(peerURL, http.MethodPost, "/v1/auth/sign-up", "", jsonType, "", map[string]string{
		"email": "outage@example.test", "password": f.random(),
	}, http.StatusOK)).Tokens
	if availability.Access == "" || availability.Refresh == "" {
		t.Fatal("outage test account omitted its session credentials")
	}
	beforeOutage := scimDeltaProcessResource(t, request(principalURL, http.MethodGet, userPath, directory.Token, "", "", nil, http.StatusOK))
	request(principalURL, http.MethodGet, "/v1/me/sessions", availability.Access, "", "", nil, http.StatusOK)
	checkOtherDecisions := func(base string) {
		t.Helper()
		batch := publicProcessData[[]struct {
			Decision string `json:"decision"`
		}](t, request(base, http.MethodPost, "/server/v1/authz/batch-check", serverKey, jsonType, "", map[string]any{
			"requests": []any{checkBody(manualMember, manualUser)},
		}, http.StatusOK))
		if len(batch) != 1 || batch[0].Decision != "allow" {
			t.Fatal("batch authorization did not allow the active member")
		}
		explanation := publicProcessData[struct {
			Decision string `json:"decision"`
		}](t, request(base, http.MethodPost, "/server/v1/authz/explain", serverKey, jsonType, "", checkBody(manualMember, manualUser), http.StatusOK))
		if explanation.Decision != "allow" {
			t.Fatal("authorization explanation did not allow the active member")
		}
		identity := publicProcessData[struct {
			Active bool `json:"active"`
		}](t, request(base, http.MethodPost, "/server/v1/tokens/introspect", serverKey, jsonType, "", map[string]string{"token": batchAgent.Key}, http.StatusOK))
		if !identity.Active {
			t.Fatal("token introspection did not recognize the active Agent key")
		}
	}
	for _, base := range []string{serverURL, peerServerURL} {
		checkAccess(base, manualMember, manualUser, "allow")
		checkOtherDecisions(base)
	}
	// The outage and recovery checks require a live operator session even when
	// the preceding provisioning steps take longer than the access token TTL.
	f.operatorToken = f.signInOperator()
	if err := harness.Pause(ctx); err != nil {
		t.Fatal("pause disposable database for outage verification")
	}
	paused := true
	t.Cleanup(func() {
		if paused {
			_ = harness.Resume(context.Background())
		}
	})
	for _, base := range []string{serverURL, peerServerURL} {
		for _, decision := range []struct {
			path string
			body any
		}{
			{path: "/server/v1/authz/check", body: checkBody(manualMember, manualUser)},
			{path: "/server/v1/authz/batch-check", body: map[string]any{"requests": []any{checkBody(manualMember, manualUser)}}},
			{path: "/server/v1/authz/explain", body: checkBody(manualMember, manualUser)},
			{path: "/server/v1/tokens/introspect", body: map[string]string{"token": batchAgent.Key}},
		} {
			response := request(base, http.MethodPost, decision.path, serverKey, jsonType, "", decision.body, http.StatusServiceUnavailable)
			if strings.Contains(string(response.body), `"decision":"allow"`) || strings.Contains(string(response.body), `"active":true`) || !strings.Contains(string(response.body), `"UNAVAILABLE"`) {
				t.Fatal("decision returned a cached result or an invalid error during the database outage")
			}
		}
	}
	for _, base := range []string{principalURL, peerURL} {
		limited, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(limited, http.MethodGet, base+"/v1/me/sessions", nil)
		if err != nil {
			cancel()
			t.Fatal("construct the session outage request")
		}
		req.Header.Set("Authorization", "Bearer "+availability.Access)
		response, err := f.client.Do(req)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode < http.StatusBadRequest {
				cancel()
				t.Fatal("a process accepted an online session while the database was unavailable")
			}
		}
		cancel()
	}
	for _, base := range []string{opsURL, peerOpsURL} {
		limited, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(limited, http.MethodGet, base+auditPath, nil)
		if err != nil {
			cancel()
			t.Fatal("construct the audit outage request")
		}
		req.Header.Set("Authorization", "Bearer "+f.operatorToken)
		response, err := f.client.Do(req)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode < http.StatusBadRequest {
				cancel()
				t.Fatal("a process exposed audit results while the database was unavailable")
			}
		}
		cancel()
	}
	patchBody, err := json.Marshal(map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": userSchema + ":displayName", "value": "Must not persist"}},
	})
	if err != nil {
		t.Fatal("encode outage PATCH")
	}
	patchCtx, cancelPatch := context.WithTimeout(ctx, 3*time.Second)
	patchRequest, err := http.NewRequestWithContext(patchCtx, http.MethodPatch, principalURL+userPath, bytes.NewReader(patchBody))
	if err != nil {
		cancelPatch()
		t.Fatal("construct outage PATCH")
	}
	patchRequest.Header.Set("Authorization", "Bearer "+directory.Token)
	patchRequest.Header.Set("Content-Type", scimType)
	patchRequest.Header.Set("If-Match", beforeOutage.Meta.Version)
	patchResponse, patchErr := f.client.Do(patchRequest)
	if patchErr == nil {
		payload, readErr := io.ReadAll(io.LimitReader(patchResponse.Body, 1<<20))
		_ = patchResponse.Body.Close()
		if readErr != nil || patchResponse.StatusCode < http.StatusBadRequest || strings.Contains(string(payload), covered.ID) {
			cancelPatch()
			t.Fatal("qualified PATCH succeeded or exposed a user during the database outage")
		}
	}
	cancelPatch()
	unavailable := request(principalURL, http.MethodGet, scimPath+"/Groups/"+group.ID+"?attributes=displayName", directory.Token, "", "", nil, http.StatusServiceUnavailable, http.Header{"If-None-Match": {"*"}})
	if strings.Contains(string(unavailable.body), group.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage exposed group data or did not return a SCIM error")
	}
	unavailable = request(principalURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": `id eq "` + covered.ID + `"`,
	}, http.StatusServiceUnavailable, http.Header{"Idempotency-Key": {"lookup-Users"}})
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage replayed an earlier SCIM search response")
	}
	unavailable = request(principalURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": `emails.value eq "new-home@example.test"`,
	}, http.StatusServiceUnavailable, http.Header{"Idempotency-Key": {"lookup-email"}})
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage replayed an earlier email search response")
	}
	unavailable = request(peerURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": quotedFilter,
	}, http.StatusServiceUnavailable)
	if strings.Contains(string(unavailable.body), quoted.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage exposed a quoted username result")
	}
	unavailable = request(principalURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": `displayName sw "RENAMED ς"`,
	}, http.StatusServiceUnavailable, http.Header{"Idempotency-Key": {"lookup-email"}})
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage replayed an earlier display-name search response")
	}
	unavailable = request(principalURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `groups.value eq "` + first.ID + `" and title eq "Principal Engineer" and active eq true`,
	}, http.StatusServiceUnavailable, http.Header{"Idempotency-Key": {"lookup-conjunction"}})
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage exposed a conjunctive search result")
	}
	unavailable = request(principalURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `id eq "` + covered.ID + `" and phoneNumbers.value pr`,
	}, http.StatusServiceUnavailable)
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage exposed a contact presence search result")
	}
	unavailable = request(peerURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `phoneNumbers.value eq "tel:+1-201-555-0123"`,
	}, http.StatusServiceUnavailable, http.Header{"Idempotency-Key": {"lookup-phone"}})
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage exposed a phone search result")
	}
	unavailable = request(peerURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `emails.type eq "work" and phoneNumbers.type eq "mobile"`,
	}, http.StatusServiceUnavailable, http.Header{"Idempotency-Key": {"lookup-contact-type"}})
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage exposed a contact type search result")
	}
	unavailable = request(peerURL, http.MethodPost, scimPath+"/Users/.search", directory.Token, scimType, "", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `emails[type eq "work" and value eq "work@example.test"]`,
	}, http.StatusServiceUnavailable, http.Header{"Idempotency-Key": {"lookup-contact-path"}})
	if strings.Contains(string(unavailable.body), covered.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("database outage exposed a contact valuePath search result")
	}
	unavailable = request(peerURL, http.MethodGet, otherUserPath, otherDirectory.Token, "", "", nil, http.StatusServiceUnavailable)
	if strings.Contains(string(unavailable.body), outsider.ID) || !strings.Contains(string(unavailable.body), `"status":"503"`) {
		t.Fatal("peer exposed directory data during the database outage")
	}
	if err := harness.Resume(ctx); err != nil {
		t.Fatal("resume disposable database for recovery verification")
	}
	paused = false
	healthURL, err := f.primary.PortEndpoint(ctx, "8090/tcp", "http")
	if err != nil {
		t.Fatal("resolve readiness listener")
	}
	recovery, cancelRecovery := context.WithTimeout(ctx, 20*time.Second)
	defer cancelRecovery()
	for {
		ready, err := http.NewRequestWithContext(recovery, http.MethodGet, healthURL+"/readyz", nil)
		if err != nil {
			t.Fatal("create readiness request")
		}
		response, err := f.client.Do(ready)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-recovery.Done():
			t.Fatal("Auth did not recover after its temporary database restarted")
		case <-time.After(250 * time.Millisecond):
		}
	}
	lookupID("Users", covered.ID, true)
	lookupEmail("NEW-HOME@EXAMPLE.TEST", true)
	lookupPhone("TEL:+1-201-555-0123", true)
	lookupDisplay("RENAMED ς WORKER", true)
	lookupQuoted(peerURL, scimPath, directory.Token, quotedFilter, 0)
	afterOutage := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, userPath, directory.Token, "", "", nil, http.StatusOK))
	if afterOutage.Meta != beforeOutage.Meta {
		t.Fatal("failed qualified PATCH changed the user version")
	}
	assertNotModified(peerURL, userPath, directory.Token, afterOutage.Meta.Version)
	lookupFiltered("Users", `groups.value eq "`+first.ID+`" and active eq true`, covered.ID)
	lookupFiltered("Users", `displayName co "ς WO"`, covered.ID)
	lookupFiltered("Groups", `displayName co "ς TE"`, first.ID)
	lookupFiltered("Users", `displayName sw "RENAMED ς"`, covered.ID)
	lookupFiltered("Groups", `displayName ew "ς TEAM"`, first.ID)
	lookupFiltered("Users", `id eq "`+covered.ID+`" and emails.value pr and phoneNumbers.value pr`, covered.ID)
	lookupFiltered("Users", uncoveredPresence)
	lookupFiltered("Users", uncoveredNumber)
	lookupFiltered("Users", uncoveredType)
	lookupFiltered("Users", uncoveredValuePath)
	lookupFiltered("Users", `emails.type eq "work" and phoneNumbers.type eq "mobile"`, covered.ID)
	lookupFiltered("Users", `emails[type eq "work" and value eq "work@example.test"]`, covered.ID)
	request(peerURL, http.MethodGet, "/v1/me/sessions", availability.Access, "", "", nil, http.StatusOK)
	for _, base := range []string{serverURL, peerServerURL} {
		checkAccess(base, uncoveredMember, uncoveredUser, "deny")
		checkAccess(base, manualMember, manualUser, "allow")
		checkOtherDecisions(base)
	}
	request(principalURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": availability.Refresh,
	}, http.StatusOK)
	recoveredOther := scimDeltaProcessResource(t, request(peerURL, http.MethodGet, otherUserPath, otherDirectory.Token, "", "", nil, http.StatusOK))
	if !recoveredOther.Active || recoveredOther.Meta.Version != otherActive.Meta.Version {
		t.Fatal("peer did not recover the committed directory user")
	}
	recoveredGroup := request(principalURL, http.MethodGet, scimPath+"/Groups/"+group.ID+"?attributes=displayName", directory.Token, "", "", nil, http.StatusOK)
	if recoveredGroup.etag != removed.etag {
		t.Fatal("database recovery did not preserve the projected group version")
	}
	lookupRelated("Users", "groups.value", group.ID)
	checkSessionAudit(peerOpsURL, f.operatorToken)

	limitedPassword := f.random()
	limited := publicProcessData[struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Tokens userTokens `json:"tokens"`
	}](t, request(principalURL, http.MethodPost, "/v1/auth/sign-up", "", jsonType, "", map[string]string{
		"email": "audit-operator@example.test", "password": limitedPassword,
	}, http.StatusOK))
	if limited.User.ID == "" || limited.Tokens.Access == "" {
		t.Fatal("limited operator registration omitted identity or session")
	}
	request(principalURL, http.MethodDelete, "/v1/me/member", limited.Tokens.Access, "", "", nil, http.StatusOK)
	createOperator := map[string]any{"user_id": limited.User.ID, "capabilities": []string{"ops:session"}}
	step(opsURL, f.operatorToken, f.operatorSecret, "ops.operators.create", createOperator)
	createdOperator := publicProcessData[struct {
		Enrollment struct {
			Secret string `json:"secret"`
		} `json:"mfa_enrollment"`
	}](t, request(opsURL, http.MethodPost, "/ops/v1/operators", f.operatorToken, jsonType, "", createOperator, http.StatusOK))
	if createdOperator.Enrollment.Secret == "" {
		t.Fatal("limited operator creation omitted MFA enrollment")
	}
	limitedLogin := publicProcessData[struct {
		Access string `json:"access_token"`
	}](t, request(peerOpsURL, http.MethodPost, "/ops/v1/auth/sign-in", "", jsonType, "", map[string]string{
		"email": "audit-operator@example.test", "password": limitedPassword, "mfa_code": f.nextTOTP(createdOperator.Enrollment.Secret),
	}, http.StatusOK))
	if limitedLogin.Access == "" {
		t.Fatal("limited operator sign-in omitted its session")
	}
	checkDenied := func(base string, status int) {
		t.Helper()
		for _, path := range []string{auditPath, exportPath} {
			denied := request(base, http.MethodGet, path, limitedLogin.Access, "", "", nil, status)
			if denied.nextCursor != "" || bytes.Contains(denied.body, []byte(secondDevice.ID)) || !bytes.Contains(denied.body, []byte(`"error"`)) {
				t.Fatal("restricted operator received an audit event or cursor")
			}
		}
	}
	checkDenied(peerOpsURL, http.StatusForbidden)
	updateCaps := func(capabilities []string) {
		t.Helper()
		step(opsURL, f.operatorToken, f.operatorSecret, "ops.operators.update", map[string]any{
			"id": limited.User.ID, "capabilities": capabilities,
		})
		request(opsURL, http.MethodPatch, "/ops/v1/operators/"+limited.User.ID, f.operatorToken, jsonType, "", map[string]any{
			"capabilities": capabilities,
		}, http.StatusOK)
	}
	updateCaps([]string{"ops:session", "ops:audit:read"})
	checkSessionAudit(peerOpsURL, limitedLogin.Access)
	updateCaps([]string{"ops:session"})
	checkDenied(peerOpsURL, http.StatusForbidden)
	request(peerOpsURL, http.MethodPost, "/ops/v1/auth/sign-out", limitedLogin.Access, "", "", nil, http.StatusOK)
	checkDenied(opsURL, http.StatusUnauthorized)
	exportLog := request(opsURL, http.MethodGet, "/ops/v1/audit-logs?action=ops.audit.export&request_id=req_process_session_export",
		f.operatorToken, "", "", nil, http.StatusOK)
	exportEvents := publicProcessData[[]audit.Event](t, exportLog)
	if len(exportEvents) != 3 || exportEvents[0].Outcome != "success" || exportEvents[0].ActorID != limited.User.ID ||
		bytes.Contains(exportLog.body, []byte(limitedLogin.Access)) || bytes.Contains(exportLog.body, []byte(sessionAuditRequestID)) {
		t.Fatal("export audit omitted the limited operator or disclosed confidential query input")
	}
	queryAudit := request(opsURL, http.MethodGet, "/ops/v1/audit-logs?"+url.Values{
		"action": {"ops.audit.list"}, "request_id": {"req_process_audit_query"},
	}.Encode(), f.operatorToken, "", "", nil, http.StatusOK)
	queryEvents := publicProcessData[[]struct {
		Action  string `json:"action"`
		Outcome string `json:"outcome"`
	}](t, queryAudit)
	if len(queryEvents) < 1 || queryEvents[0].Action != "ops.audit.list" || queryEvents[0].Outcome != "success" ||
		strings.Contains(string(queryAudit.body), f.operatorToken) || strings.Contains(string(queryAudit.body), limitedLogin.Access) {
		t.Fatal("operator query was not safely audited")
	}
}
