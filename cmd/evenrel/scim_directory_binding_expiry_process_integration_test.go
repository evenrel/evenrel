package main

import (
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSCIMReactivationRechecksAuthorityAfterBindingExpiryThroughPublicProcesses(t *testing.T) {
	t.Parallel()
	const jsonType = "application/json"
	const scimType = "application/scim+json"
	const workerPermission = "auth.members:read"
	const workerName = "Expiring employee"
	f := startPublicAuthProcess(t, "http://localhost")
	admin := f.registerSpaceAdmin(t, "binding-admin@example.test", "Workforce", "binding-workforce")
	configurator := f.registerSpaceAdmin(t, "binding-configurator@example.test", "Configurator account", "binding-configurator")
	spacePath := "/v1/spaces/" + admin.spaceID
	postAsAdmin := func(path string, body any) publicProcessResponse {
		t.Helper()
		return f.request(f.principalURL, http.MethodPost, path, admin.token, jsonType, "", body, http.StatusOK)
	}
	configuratorMember := publicProcessData[authorization.Member](t, postAsAdmin(spacePath+"/members", map[string]string{
		"name": "Directory configurator", "type": "human", "user_id": configurator.userID,
	}))
	postAsAdmin(spacePath+"/grants", map[string]any{
		"grantee": map[string]string{"member_id": configuratorMember.ID},
		"permissions": []string{
			"auth.connections:manage", "auth.bindings:manage", "auth.grants:assign", workerPermission,
		},
		"scope": "space",
	})
	adminFactor := admin.enrollTOTP()
	configuratorFactor := configurator.enrollTOTP()
	configuratorSession := publicProcessData[struct {
		Access string `json:"access_token"`
	}](t, f.request(f.peerURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": configurator.refresh, "member_id": configuratorMember.ID,
	}, http.StatusOK))
	rightInput := map[string]any{
		"holder_member_id": configuratorMember.ID, "permissions": []string{workerPermission},
		"anchor_space_id": admin.spaceID, "covers_subtree": false, "can_redelegate": false,
	}
	rightProof := maps.Clone(rightInput)
	rightProof["space_id"] = admin.spaceID
	rightProof["anchor_group_id"] = ""
	rightProof["expires_at"] = nil
	grantCoverage := func() authorization.AssignmentRight {
		t.Helper()
		f.step(f.principalURL, admin.token, adminFactor, "assignment_rights.create", rightProof)
		return publicProcessData[authorization.AssignmentRight](t, postAsAdmin(spacePath+"/assign-rights", rightInput))
	}
	initialRight := grantCoverage()

	const directoryName = "Workforce directory"
	f.step(f.peerURL, configuratorSession.Access, configuratorFactor, "directories.create", map[string]any{
		"operation": "directories.create", "space_id": admin.spaceID, "name": directoryName,
		"sso_connection_id": nil, "sso_identity_claim": nil,
	})
	directory := publicProcessData[enterprise.Directory](t, f.request(f.peerURL, http.MethodPost, spacePath+"/directories", configuratorSession.Access,
		jsonType, "", map[string]string{"name": directoryName}, http.StatusOK))
	usersPath := "/scim/v2/" + directory.ID + "/Users"
	directoryToken := directory.Token.Value()
	worker := scimDeltaProcessResource(t, f.request(f.principalURL, http.MethodPost, usersPath, directoryToken, scimType, "", map[string]any{
		"externalId": "expiring-worker", "userName": "expiring-worker@example.test", "displayName": workerName, "active": true,
	}, http.StatusCreated))
	userPath := usersPath + "/" + worker.ID
	members := publicProcessData[[]authorization.Member](t, f.request(f.peerURL, http.MethodGet, spacePath+"/members", admin.token, "", "", nil, http.StatusOK))
	workerIndex := slices.IndexFunc(members, func(m authorization.Member) bool { return m.Name == workerName })
	if workerIndex < 0 {
		t.Fatal("directory-provisioned member was not visible on the peer")
	}
	workerMemberID := members[workerIndex].ID
	bindingsPath := spacePath + "/members/" + workerMemberID + "/users"
	readBindings := func() []authorization.Binding {
		t.Helper()
		return publicProcessData[[]authorization.Binding](t, f.request(f.peerURL, http.MethodGet, bindingsPath, admin.token, "", "", nil, http.StatusOK))
	}
	initialBindings := readBindings()
	if len(initialBindings) != 1 || initialBindings[0].Status != "active" || initialBindings[0].UserID == "" {
		t.Fatal("directory provisioning did not expose one active employee binding")
	}
	workerID := initialBindings[0].UserID
	postAsAdmin(spacePath+"/grants", map[string]any{
		"grantee": map[string]string{"member_id": workerMemberID}, "permissions": []string{workerPermission}, "scope": "space",
	})
	setActive := func(base, version, requestID string, active bool, status int) publicProcessResponse {
		t.Helper()
		return f.request(base, http.MethodPatch, userPath, directoryToken, scimType, version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "replace", "path": "active", "value": active}},
		}, status, http.Header{"X-Request-Id": {requestID}})
	}
	inactive := scimDeltaProcessResource(t, setActive(f.principalURL, worker.Meta.Version, "req_scim_binding_expiry_deactivate", false, http.StatusOK))
	if inactive.Active || inactive.Meta.Version == worker.Meta.Version {
		t.Fatal("directory deactivation did not commit")
	}
	f.step(f.principalURL, admin.token, adminFactor, "assignment_rights.revoke", map[string]string{
		"space_id": admin.spaceID, "assignment_right_id": initialRight.ID,
	})
	f.request(f.principalURL, http.MethodDelete, spacePath+"/assign-rights/"+initialRight.ID, admin.token, "", "", nil, http.StatusOK)

	// Leave time for a fresh TOTP step and let the real binding clock expire.
	expiresAt := time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond)
	wireExpiry := expiresAt.Format(time.RFC3339Nano)
	f.step(f.principalURL, admin.token, adminFactor, "members.bindings.create", map[string]string{
		"space_id": admin.spaceID, "member_id": workerMemberID, "user_id": workerID, "expires_at": wireExpiry,
	})
	postAsAdmin(bindingsPath, map[string]string{"user_id": workerID, "expires_at": wireExpiry})
	timedBinding := readBindings()
	if len(timedBinding) != 1 || timedBinding[0].UserID != workerID || timedBinding[0].Status != "active" ||
		timedBinding[0].ExpiresAt != wireExpiry || !time.Now().Before(expiresAt) {
		t.Fatal("the peer did not observe the unexpired manual binding")
	}
	timer := time.NewTimer(time.Until(expiresAt.Add(time.Second)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal("test ended before the manual binding expired")
	}

	readPolicyVersion := func() int64 {
		t.Helper()
		return publicProcessData[authorization.Space](t, f.request(f.peerURL, http.MethodGet, spacePath, admin.token, "", "", nil, http.StatusOK)).PolicyVersion
	}
	updateAudits := func(requestID string) []audit.Event {
		t.Helper()
		return publicProcessData[[]audit.Event](t, f.request(f.peerURL, http.MethodGet, spacePath+"/audit-logs?action=scim.user.update&request_id="+requestID,
			admin.token, "", "", nil, http.StatusOK))
	}
	expiredBindings, beforeDenied := readBindings(), readPolicyVersion()
	const deniedID = "req_scim_binding_expiry_denied"
	setActive(f.principalURL, inactive.Meta.Version, deniedID, true, http.StatusForbidden)
	stillInactive := scimDeltaProcessResource(t, f.request(f.peerURL, http.MethodGet, userPath, directoryToken, "", "", nil, http.StatusOK))
	deniedAuditedAsSuccess := slices.ContainsFunc(updateAudits(deniedID), func(event audit.Event) bool { return event.Outcome == "success" })
	if stillInactive.Active || stillInactive.Meta != inactive.Meta || !slices.Equal(readBindings(), expiredBindings) ||
		readPolicyVersion() != beforeDenied || deniedAuditedAsSuccess {
		t.Fatal("the denied reactivation changed the directory user, expired binding, policy version or success audit")
	}

	grantCoverage()
	beforeRetry := readPolicyVersion()
	const retryID = "req_scim_binding_expiry_retry"
	restored := scimDeltaProcessResource(t, setActive(f.peerURL, inactive.Meta.Version, retryID, true, http.StatusOK))
	if !restored.Active || restored.Meta.Version == inactive.Meta.Version {
		t.Fatal("reactivation did not commit when retried with the original version and restored coverage")
	}
	restoredBindings := readBindings()
	if len(restoredBindings) != 1 || restoredBindings[0].UserID != workerID || restoredBindings[0].Status != "active" || restoredBindings[0].ExpiresAt != "" {
		t.Fatal("the successful reactivation did not restore the intended directory binding")
	}
	afterRetry := readPolicyVersion()
	events := updateAudits(retryID)
	if afterRetry <= beforeRetry || len(events) != 1 || events[0].ActorID != directory.ID || events[0].MemberID != workerMemberID ||
		events[0].ResourceID != worker.ID || events[0].Outcome != "success" || events[0].PolicyVersion != afterRetry {
		t.Fatal("the successful reactivation did not record its policy and directory audit together")
	}
}
