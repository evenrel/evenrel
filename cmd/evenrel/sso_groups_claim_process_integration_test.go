package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"testing"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSSOGroupsClaimUpdateThroughPublicProcesses(t *testing.T) {
	t.Parallel()
	const jsonType = "application/json"
	f := startPublicAuthProcess(t, "http://localhost")
	admin := f.registerSpaceAdmin(t, "workforce-admin@example.test", "Workforce", "workforce")
	factor := admin.enrollTOTP()
	space := "/v1/spaces/" + admin.spaceID
	post := func(path string, body any) publicProcessResponse {
		t.Helper()
		return f.request(f.principalURL, http.MethodPost, path, admin.token, jsonType, "", body, http.StatusOK)
	}
	type resource struct {
		ID string `json:"id"`
	}
	role := publicProcessData[resource](t, post(space+"/roles", map[string]any{
		"name": "Workforce auditor", "permissions": []string{"auth.audit:read"},
	}))
	if role.ID == "" {
		t.Fatal("creating the workforce role did not return an ID")
	}
	limited := f.registerSpaceAdmin(t, "workforce-settings@example.test", "Other customer", "other-customer")
	limitedFactor := limited.enrollTOTP()
	member := publicProcessData[resource](t, post(space+"/members", map[string]string{
		"name": "Settings administrator", "type": "human", "user_id": limited.userID,
	}))
	if member.ID == "" {
		t.Fatal("creating a member for the settings administrator did not return an ID")
	}
	post(space+"/grants", map[string]any{"grantee": map[string]string{"member_id": member.ID},
		"permissions": []string{"auth.connections:manage", "auth.grants:assign"}, "scope": "space"})
	selected := publicProcessData[struct {
		Access string `json:"access_token"`
	}](t, f.request(f.peerURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": limited.refresh, "member_id": member.ID,
	}, http.StatusOK))
	if selected.Access == "" {
		t.Fatal("the settings administrator could not select their workforce membership")
	}

	// Registration validates and stores the IdP configuration locally. This
	// workflow does not start an upstream login or contact the registered URL.
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	secret := f.random()
	mappings := map[string]string{"engineering": role.ID}
	connectionBody := map[string]any{
		"name": "Workforce directory", "provider": "oidc", "issuer": "https://idp.example.test",
		"client_id": "workforce-client", "client_secret": secret, "redirect_uri": "https://app.example.test/sso/callback",
		"groups_claim": "groups", "role_mappings": mappings,
	}
	proof := maps.Clone(connectionBody)
	delete(proof, "client_secret")
	proof["operation"], proof["space_id"], proof["client_secret_digest"] = "sso_connections.create", admin.spaceID, hash(secret)
	proof["saml_metadata_digest"], proof["covers_subtree"] = hash(""), false
	f.step(f.principalURL, admin.token, factor, "sso_connections.create", proof)
	list := space + "/sso-connections"
	created := post(list, connectionBody)
	conn := publicProcessData[enterprise.Connection](t, created)
	if conn.ID == "" || conn.GroupsClaim != "groups" || !maps.Equal(conn.RoleMappings, mappings) || created.etag == "" || bytes.Contains(created.body, []byte(secret)) {
		t.Fatal("SSO connection registration did not return the original public configuration and version")
	}
	path := list + "/" + conn.ID
	const claim = "workforce_groups"
	update := map[string]string{"groups_claim": claim}
	updateProof := map[string]string{"operation": "sso_connections.update", "space_id": admin.spaceID,
		"connection_id": conn.ID, "if_match": created.etag, "groups_claim_digest": hash(claim)}
	f.step(f.peerURL, selected.Access, limitedFactor, "sso_connections.update", updateProof)
	denied := f.request(f.principalURL, http.MethodPatch, path, selected.Access, jsonType, created.etag, update, http.StatusForbidden)
	var failure struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(denied.body, &failure) != nil || failure.Error.Code != "AUTHORITY_DELTA_NOT_COVERED" {
		t.Fatal("a settings administrator without the role's assignment right must not change its group source")
	}
	const requestID = "req_workforce_group_source_change"
	f.step(f.principalURL, admin.token, factor, "sso_connections.update", updateProof)
	changed := f.request(f.principalURL, http.MethodPatch, path, admin.token, jsonType, created.etag, update,
		http.StatusOK, http.Header{"X-Request-Id": {requestID}})
	if changed.etag == "" || changed.etag == created.etag {
		t.Fatal("changing the claim did not advance the connection version")
	}
	f.step(f.peerURL, admin.token, factor, "sso_connections.update", updateProof)
	f.request(f.peerURL, http.MethodPatch, path, admin.token, jsonType, created.etag, update, http.StatusPreconditionFailed)
	f.step(f.principalURL, admin.token, factor, "sso_connections.get", map[string]string{
		"operation": "sso_connections.get", "space_id": admin.spaceID, "connection_id": conn.ID,
	})
	read := f.request(f.peerURL, http.MethodGet, path, admin.token, "", "", nil, http.StatusOK)
	for _, view := range []publicProcessResponse{changed, read} {
		current := publicProcessData[enterprise.Connection](t, view)
		if current.ID != conn.ID || current.SpaceID != admin.spaceID || current.GroupsClaim != claim || !maps.Equal(current.RoleMappings, mappings) ||
			view.etag != changed.etag || bytes.Contains(view.body, []byte(secret)) {
			t.Fatal("the two Auth processes did not agree on the saved public connection and role mapping")
		}
	}
	events := f.request(f.peerURL, http.MethodGet, space+"/audit-logs?action=sso.connection.role_mappings.update&request_id="+requestID, admin.token, "", "", nil, http.StatusOK)
	rows := publicProcessData[[]audit.Event](t, events)
	if len(rows) != 1 || rows[0].UserID != admin.userID || rows[0].MemberID != admin.memberID || rows[0].ActorID != admin.memberID ||
		rows[0].ResourceID != conn.ID || rows[0].RequestID != requestID || rows[0].SpaceID != admin.spaceID || rows[0].Outcome != "success" {
		t.Fatal("the claim update audit did not retain the acting administrator, request and connection")
	}
	var metadata struct {
		ClaimChanged string `json:"groups_claim_changed"`
		Changed      string `json:"changed"`
	}
	if json.Unmarshal(rows[0].Metadata, &metadata) != nil || metadata.ClaimChanged != "true" || metadata.Changed != "1" ||
		bytes.Contains(events.body, []byte(secret)) || bytes.Contains(events.body, []byte(claim)) {
		t.Fatal("the claim update audit did not record the change count without private configuration")
	}
}
