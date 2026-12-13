package protocol

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/plane/principal"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/pquerna/otp/totp"
)

type scimRightsFixture struct {
	client    employeeLifecycleClient
	sessions  *session.Service
	admin     session.Tokens
	spaceID   string
	ownerID   string
	directory enterprise.Directory
	service   *enterprise.Service
	proofs    int
}

func newSCIMRightsFixture(t *testing.T) scimRightsFixture {
	t.Helper()
	const adminID = "usr_sso_http_owner"
	st, authz, svc, owner, spaceID, _ := newSSOHTTPFixture(t)
	sessions := svc.Sessions
	sessions.Factors = &factor.Service{Store: st, DataKey: svc.DataKey}
	authz.StepUp = sessions
	svc.StepUp = sessions
	admin, err := sessions.CreateForMember(t.Context(), adminID, owner.ID, nil, "SCIM rights test", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	(&principal.API{Authorization: authz, Sessions: sessions, Enterprise: svc}).Register(humago.New(mux, route.HumaConfig("SCIM rights", "1")))
	(HTTP{Enterprise: svc}).Register(mux)
	host := httptest.NewTLSServer(route.Middleware(route.Principal, mux))
	t.Cleanup(host.Close)
	f := scimRightsFixture{client: employeeLifecycleClient{server: host}, sessions: sessions, admin: admin, spaceID: spaceID, ownerID: owner.ID, service: svc}
	f.stepUp(t, "directories.create", map[string]any{
		"operation": "directories.create", "space_id": spaceID, "name": "Workforce", "sso_connection_id": nil, "sso_identity_claim": nil,
	})
	f.directory = employeeLifecycleData[enterprise.Directory](t, f.client.send(t, http.MethodPost, f.spacePath()+"/directories", admin.AccessToken,
		"application/json", "", map[string]string{"name": "Workforce"}))
	if f.directory.ID == "" || f.directory.Token.Value() == "" {
		t.Fatal("directory creation did not return its identifier and token")
	}
	return f
}

func (f scimRightsFixture) spacePath() string { return "/v1/spaces/" + f.spaceID }
func (f scimRightsFixture) scimPath() string  { return "/scim/v2/" + f.directory.ID }

func (f *scimRightsFixture) stepUp(t *testing.T, operation string, request any) {
	t.Helper()
	// Each authorization uses a fresh test factor, so no consumed TOTP step is replayed.
	f.proofs++
	enrollment, err := f.sessions.Factors.EnrollTOTPForUser(t.Context(), "usr_sso_http_owner", "sso-http-owner@example.test", fmt.Sprintf("rights-test-%d", f.proofs))
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	res := f.client.send(t, http.MethodPost, "/v1/auth/step-up", f.admin.AccessToken, "application/json", "", map[string]any{
		"operation": operation, "request": request, "mfa_code": code,
	})
	if res.status != http.StatusOK {
		res.requireStatus(t, http.StatusOK)
		t.FailNow()
	}
}

func (f scimRightsFixture) provision(t *testing.T, kind string, payload map[string]any) scimTestResource {
	t.Helper()
	res := f.client.send(t, http.MethodPost, f.scimPath()+"/"+kind, f.directory.Token.Value(), "application/scim+json", "", payload)
	if res.status != http.StatusCreated {
		res.requireStatus(t, http.StatusCreated)
		t.FailNow()
	}
	var out scimTestResource
	if err := json.Unmarshal(res.body, &out); err != nil || out.ID == "" || out.Meta.Version == "" {
		t.Fatal("SCIM creation did not return a versioned resource")
	}
	return out
}

func (f scimRightsFixture) memberID(t *testing.T, name string) string {
	t.Helper()
	members := employeeLifecycleData[[]authorization.Member](t, f.client.send(t, http.MethodGet, f.spacePath()+"/members?type=human", f.admin.AccessToken, "", "", nil))
	for _, member := range members {
		if member.Name == name {
			return member.ID
		}
	}
	t.Fatal("SCIM user was absent from the public member list")
	return ""
}

func (f *scimRightsFixture) assignment(t *testing.T, memberID, anchorID string, descendants bool) {
	t.Helper()
	permissions := []string{"auth.members:read"}
	request := map[string]any{
		"space_id": f.spaceID, "holder_member_id": memberID, "permissions": permissions,
		"anchor_space_id": "", "anchor_group_id": anchorID, "covers_subtree": descendants,
		"can_redelegate": false, "expires_at": nil,
	}
	f.stepUp(t, "assignment_rights.create", request)
	created := employeeLifecycleData[authorization.AssignmentRight](t, f.client.send(t, http.MethodPost, f.spacePath()+"/assign-rights", f.admin.AccessToken, "application/json", "", map[string]any{
		"holder_member_id": memberID, "permissions": permissions, "anchor_group_id": anchorID,
		"covers_subtree": descendants, "can_redelegate": false,
	}))
	if created.HolderMemberID != memberID || created.AnchorGroupID != anchorID || created.CoversSubtree != descendants {
		t.Fatal("assignment-right response did not preserve the requested holder and scope")
	}
}

func (f scimRightsFixture) addMember(t *testing.T, group scimTestResource, userID string) employeeLifecycleResponse {
	t.Helper()
	return f.client.send(t, http.MethodPatch, f.scimPath()+"/Groups/"+group.ID, f.directory.Token.Value(), "application/scim+json", group.Meta.Version, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "add", "path": "members", "value": []map[string]string{{"value": userID}}}},
	})
}

func TestSCIMGroupSyncWithOverlappingAssignmentRightAnchors(t *testing.T) {
	f := newSCIMRightsFixture(t)
	user := f.provision(t, "Users", map[string]any{"externalId": "rights-worker", "userName": "rights-worker@example.test", "displayName": "Rights Worker", "active": true})
	memberID := f.memberID(t, "Rights Worker")
	createGroup := func(name, parentID string) authorization.Group {
		t.Helper()
		return employeeLifecycleData[authorization.Group](t, f.client.send(t, http.MethodPost, f.spacePath()+"/groups", f.admin.AccessToken, "application/json", "", map[string]string{"name": name, "parent_group_id": parentID}))
	}
	root := createGroup("Resource root", "")
	group := f.provision(t, "Groups", map[string]any{"externalId": "directory-team", "displayName": "Directory Team"})
	parent, child := createGroup("First resource group", root.ID), createGroup("Second resource group", root.ID)
	// The evaluator orders anchors by ID. Put the lower ID above the higher ID so
	// it must compare distinct but overlapping rights before the exact match.
	if child.ID < parent.ID {
		parent, child = child, parent
	}
	move := f.client.send(t, http.MethodPost, f.spacePath()+"/groups/"+child.ID+"/move", f.admin.AccessToken, "application/json", "", map[string]string{"parent_group_id": parent.ID})
	if move.status != http.StatusOK {
		move.requireStatus(t, http.StatusOK)
		t.FailNow()
	}
	f.assignment(t, memberID, parent.ID, true)
	f.assignment(t, memberID, child.ID, false)
	res := f.addMember(t, group, user.ID)
	if res.status != http.StatusOK {
		res.requireStatus(t, http.StatusOK)
		t.FailNow()
	}
	current := f.client.send(t, http.MethodGet, f.scimPath()+"/Groups/"+group.ID, f.directory.Token.Value(), "", "", nil)
	if current.status != http.StatusOK {
		current.requireStatus(t, http.StatusOK)
		t.FailNow()
	}
	var updated scimTestResource
	if err := json.Unmarshal(current.body, &updated); err != nil || len(updated.Members) != 1 || updated.Members[0].Value != user.ID || updated.Meta.Version == group.Meta.Version {
		t.Fatal("SCIM membership was not committed and versioned")
	}
}

func TestSCIMGroupDeletionWithAnchoredAuthority(t *testing.T) {
	f := newSCIMRightsFixture(t)
	employeeLifecycleData[authorization.Group](t, f.client.send(t, http.MethodPost, f.spacePath()+"/groups", f.admin.AccessToken, "application/json", "", map[string]string{"name": "Resource root"}))
	group := f.provision(t, "Groups", map[string]any{"externalId": "target", "displayName": "Target"})
	other := f.provision(t, "Groups", map[string]any{"externalId": "other", "displayName": "Other"})
	user := f.provision(t, "Users", map[string]any{"externalId": "worker", "userName": "worker@example.test", "displayName": "Worker", "active": true})
	memberID := f.memberID(t, "Worker")

	list := enterprise.DirectoryGroupList{SpaceID: f.spaceID, DirectoryID: f.directory.ID}
	f.stepUp(t, enterprise.DirectoryGroupListOperation, list.Request())
	res := f.client.send(t, http.MethodGet, f.spacePath()+"/directories/"+f.directory.ID+"/groups", f.admin.AccessToken, "", "", nil)
	res.requireStatus(t, http.StatusOK)
	var page enterprise.DirectoryGroupPage
	if err := json.Unmarshal(res.body, &page); err != nil {
		t.Fatal(err)
	}
	var groupID string
	for _, item := range page.Data {
		if item.ID == group.ID {
			groupID = item.GroupID
		}
	}
	if groupID == "" {
		t.Fatal("directory group was not discoverable")
	}
	role := employeeLifecycleData[authorization.Role](t, f.client.send(t, http.MethodPost, f.spacePath()+"/roles", f.admin.AccessToken, "application/json", "", map[string]any{
		"name": "Group reader", "permissions": []string{"auth.members:read"},
	}))
	grant := authorization.GrantInput{RoleID: role.ID, Scope: "group", AnchorGroupID: groupID}
	f.stepUp(t, authorization.DirectoryGroupGrantOperation, authorization.DirectoryGroupGrantRequest(f.spaceID, f.directory.ID, group.ID, grant))
	employeeLifecycleData[authorization.Grant](t, f.client.send(t, http.MethodPost, f.spacePath()+"/directories/"+f.directory.ID+"/groups/"+group.ID+"/grants", f.admin.AccessToken, "application/json", "", map[string]string{
		"role_id": role.ID, "scope": "group", "anchor_group_id": groupID,
	}))
	res = f.addMember(t, group, user.ID)
	res.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(res.body, &group); err != nil {
		t.Fatal(err)
	}
	f.assignment(t, memberID, groupID, false)
	res = f.client.send(t, http.MethodDelete, f.scimPath()+"/Groups/"+group.ID, f.directory.Token.Value(), "application/scim+json", group.Meta.Version, nil)
	res.requireStatus(t, http.StatusNoContent)
	f.client.send(t, http.MethodGet, f.scimPath()+"/Groups/"+group.ID, f.directory.Token.Value(), "", "", nil).requireStatus(t, http.StatusNotFound)
	f.addMember(t, other, user.ID).requireStatus(t, http.StatusOK)
	res = f.client.send(t, http.MethodGet, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "", "", nil)
	res.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(res.body, &user); err != nil {
		t.Fatal(err)
	}
	patchActive := func(active bool) employeeLifecycleResponse {
		t.Helper()
		return f.client.send(t, http.MethodPatch, f.scimPath()+"/Users/"+user.ID, f.directory.Token.Value(), "application/scim+json", user.Meta.Version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "replace", "path": "active", "value": active}},
		})
	}
	res = patchActive(false)
	res.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(res.body, &user); err != nil {
		t.Fatal(err)
	}
	inactiveVersion := user.Meta.Version
	res = patchActive(true)
	res.requireStatus(t, http.StatusOK)
	if err := json.Unmarshal(res.body, &user); err != nil || !user.Active || user.Meta.Version == inactiveVersion {
		t.Fatal("reactivation did not commit the active user and a new version")
	}
	f.stepUp(t, "assignment_rights.list", map[string]string{"space_id": f.spaceID})
	rights := employeeLifecycleData[[]authorization.AssignmentRight](t, f.client.send(t, http.MethodGet, f.spacePath()+"/assign-rights", f.admin.AccessToken, "", "", nil))
	for _, right := range rights {
		if right.HolderMemberID == memberID && right.AnchorGroupID == groupID {
			return
		}
	}
	t.Fatal("historical assignment-right configuration was unexpectedly removed")
}
