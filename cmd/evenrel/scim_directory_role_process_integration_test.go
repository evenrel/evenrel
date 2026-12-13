package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestDirectoryRoleExpansionChecksEditorThroughPublicProcesses(t *testing.T) {
	t.Parallel()
	const jsonType = "application/json"
	const scimType = "application/scim+json"
	f := startPublicAuthProcess(t, "http://localhost")
	admin := f.registerSpaceAdmin(t, "directory-role-admin@example.test", "Workforce", "directory-role-workforce")
	editor := f.registerSpaceAdmin(t, "directory-role-editor@example.test", "Editor account", "directory-role-editor")
	space := "/v1/spaces/" + admin.spaceID
	post := func(path string, body any) publicProcessResponse {
		t.Helper()
		return f.request(f.principalURL, http.MethodPost, path, admin.token, jsonType, "", body, http.StatusOK)
	}
	editorMember := publicProcessData[authorization.Member](t, post(space+"/members", map[string]string{
		"name": "Role editor", "type": "human", "user_id": editor.userID,
	}))
	post(space+"/grants", map[string]any{
		"grantee":     map[string]string{"member_id": editorMember.ID},
		"permissions": []string{"auth.roles:manage"}, "scope": "space",
	})
	selected := publicProcessData[struct {
		Access string `json:"access_token"`
	}](t, f.request(f.peerURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": editor.refresh, "member_id": editorMember.ID,
	}, http.StatusOK))
	if selected.Access == "" {
		t.Fatal("role editor did not obtain a workforce member session")
	}
	createRole := func(name string) authorization.Role {
		t.Helper()
		return publicProcessData[authorization.Role](t, post(space+"/roles", map[string]any{
			"name": name, "permissions": []string{"auth.members:read"},
		}))
	}
	ordinaryRoot := publicProcessData[authorization.Group](t, post(space+"/groups", map[string]string{"name": "Workforce root"}))
	ordinaryGroup := publicProcessData[authorization.Group](t, post(space+"/groups", map[string]string{
		"name": "Ordinary recipients", "parent_group_id": ordinaryRoot.ID,
	}))
	ordinaryRole := createRole("Ordinary reader")
	post(space+"/grants", map[string]any{
		"grantee": map[string]string{"group_id": ordinaryGroup.ID}, "role_id": ordinaryRole.ID, "scope": "space",
	})
	directoryRole := createRole("Directory reader")
	factor := admin.enrollTOTP()
	f.step(f.principalURL, admin.token, factor, "directories.create", map[string]any{
		"operation": "directories.create", "space_id": admin.spaceID, "name": "Workforce directory",
		"sso_connection_id": nil, "sso_identity_claim": nil,
	})
	directory := publicProcessData[enterprise.Directory](t, post(space+"/directories", map[string]string{"name": "Workforce directory"}))
	group := scimDeltaProcessResource(t, f.request(f.peerURL, http.MethodPost, "/scim/v2/"+directory.ID+"/Groups", directory.Token.Value(), scimType, "",
		map[string]string{"displayName": "Directory recipients", "externalId": "directory-recipients"}, http.StatusCreated))
	if len(group.Members) != 0 {
		t.Fatal("the prospective directory cohort must start empty")
	}
	grant := authorization.GrantInput{RoleID: directoryRole.ID}
	f.step(f.peerURL, admin.token, factor, authorization.DirectoryGroupGrantOperation, authorization.DirectoryGroupGrantRequest(admin.spaceID, directory.ID, group.ID, grant))
	post(space+"/directories/"+directory.ID+"/groups/"+group.ID+"/grants", map[string]string{"role_id": directoryRole.ID})

	rolePath := space + "/roles"
	patch := func(base, token, roleID, name, requestID string, permissions []string, status int) publicProcessResponse {
		t.Helper()
		return f.request(base, http.MethodPatch, rolePath+"/"+roleID, token, jsonType, "", map[string]any{
			"name": name, "permissions": permissions,
		}, status, http.Header{"X-Request-Id": {requestID}})
	}
	readRole := func(id string) authorization.Role {
		t.Helper()
		roles := publicProcessData[[]authorization.Role](t, f.request(f.peerURL, http.MethodGet, rolePath, admin.token, "", "", nil, http.StatusOK))
		for _, role := range roles {
			if role.ID == id {
				return role
			}
		}
		t.Fatal("the updated role was absent from the peer")
		return authorization.Role{}
	}
	readVersion := func() int64 {
		t.Helper()
		result := publicProcessData[authorization.Space](t, f.request(f.peerURL, http.MethodGet, space, admin.token, "", "", nil, http.StatusOK))
		if result.PolicyVersion <= 0 {
			t.Fatal("Space read omitted the policy version")
		}
		return result.PolicyVersion
	}
	roleAudits := func(requestID string) []audit.Event {
		t.Helper()
		return publicProcessData[[]audit.Event](t, f.request(f.peerURL, http.MethodGet, space+"/audit-logs?action=role.update&request_id="+requestID,
			admin.token, "", "", nil, http.StatusOK))
	}
	expanded := []string{"auth.audit:read", "auth.members:read"}
	patch(f.peerURL, selected.Access, ordinaryRole.ID, ordinaryRole.Name, "req_directory_role_ordinary", expanded, http.StatusOK)

	before := readVersion()
	const deniedID = "req_directory_role_denied"
	denied := patch(f.principalURL, selected.Access, directoryRole.ID, "Unapproved directory role", deniedID, expanded, http.StatusForbidden)
	var failure struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(denied.body, &failure) != nil || failure.Error.Code != "AUTHORITY_DELTA_NOT_COVERED" {
		t.Fatal("expanding the directory role without coverage did not return the authority delta denial")
	}
	current := readRole(directoryRole.ID)
	if current.Name != directoryRole.Name || !slices.Equal(current.Permissions, directoryRole.Permissions) || readVersion() != before || len(roleAudits(deniedID)) != 0 {
		t.Fatal("the denied role update changed peer-visible policy or recorded success")
	}

	const renamed = "Directory reader for workforce"
	patch(f.principalURL, selected.Access, directoryRole.ID, renamed, "req_directory_role_rename", directoryRole.Permissions, http.StatusOK)
	const acceptedID = "req_directory_role_approved"
	patch(f.principalURL, admin.token, directoryRole.ID, renamed, acceptedID, expanded, http.StatusOK)
	approved := readRole(directoryRole.ID)
	events := roleAudits(acceptedID)
	if approved.Name != renamed || !slices.Equal(approved.Permissions, expanded) || len(events) != 1 ||
		events[0].Outcome != "success" || events[0].MemberID != admin.memberID || events[0].ResourceID != directoryRole.ID ||
		events[0].PolicyVersion != readVersion() || events[0].PolicyVersion <= before {
		t.Fatal("the approved expansion did not publish the role, policy version and one audit together")
	}

	patch(f.principalURL, selected.Access, directoryRole.ID, renamed, "req_directory_role_narrow", directoryRole.Permissions, http.StatusOK)
	if narrowed := readRole(directoryRole.ID); !slices.Equal(narrowed.Permissions, directoryRole.Permissions) {
		t.Fatal("a permitted narrowing did not reach the peer")
	}
}
