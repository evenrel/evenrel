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
	"github.com/pquerna/otp/totp"
)

func TestSCIMSharedMemberReactivationUsesCurrentAuthorityAndBindingPolicy(t *testing.T) {
	for _, scenario := range []string{"uncovered", "covered", "single"} {
		t.Run(scenario, func(t *testing.T) {
			const adminUser = "usr_sso_http_owner"
			const jsonType = "application/json"
			const scimType = "application/scim+json"

			st, authz, svc, owner, spaceID, _ := newSSOHTTPFixture(t)
			sessions := svc.Sessions
			sessions.Factors = &factor.Service{Store: st, DataKey: svc.DataKey}
			authz.StepUp = sessions
			svc.StepUp = sessions
			admin, err := sessions.CreateForMember(t.Context(), adminUser, owner.ID, nil, "shared reactivation test", 1)
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			(&principal.API{Authorization: authz, Sessions: sessions, Enterprise: svc}).Register(humago.New(mux, route.HumaConfig("Shared reactivation", "1")))
			(HTTP{Enterprise: svc}).Register(mux)
			host := httptest.NewTLSServer(route.Middleware(route.Principal, mux))
			t.Cleanup(host.Close)
			client := employeeLifecycleClient{server: host}
			spacePath := "/v1/spaces/" + spaceID
			require := func(res employeeLifecycleResponse, status int) {
				t.Helper()
				if res.status != status {
					res.requireStatus(t, status)
					t.FailNow()
				}
			}
			proofNumber := 0
			prove := func(operation string, request map[string]any) {
				t.Helper()
				// A fresh test factor provides an independent single-use code.
				proofNumber++
				enrollment, err := sessions.Factors.EnrollTOTPForUser(t.Context(), adminUser, "sso-http-owner@example.test", fmt.Sprintf("test-%d", proofNumber))
				if err != nil {
					t.Fatal(err)
				}
				code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				require(client.send(t, http.MethodPost, "/v1/auth/step-up", admin.AccessToken, jsonType, "", map[string]any{
					"operation": operation, "mfa_code": code, "request": request,
				}), http.StatusOK)
			}

			prove("directories.create", map[string]any{
				"operation": "directories.create", "space_id": spaceID, "name": "Workforce",
				"sso_connection_id": nil, "sso_identity_claim": nil,
			})
			directory := employeeLifecycleData[enterprise.Directory](t, client.send(t, http.MethodPost, spacePath+"/directories", admin.AccessToken, jsonType, "", map[string]string{"name": "Workforce"}))
			if directory.ID == "" || directory.Token.Value() == "" {
				t.Fatal("directory creation did not return its ID and one-time token")
			}
			scimPath := "/scim/v2/" + directory.ID
			res := client.send(t, http.MethodPost, scimPath+"/Users", directory.Token.Value(), scimType, "", map[string]any{
				"externalId": "worker", "userName": "worker@example.test", "displayName": "Shared Worker", "active": true,
			})
			require(res, http.StatusCreated)
			var worker scimTestResource
			if err := json.Unmarshal(res.body, &worker); err != nil || worker.ID == "" {
				t.Fatal("SCIM user creation did not return a user")
			}
			members := employeeLifecycleData[[]authorization.Member](t, client.send(t, http.MethodGet, spacePath+"/members?type=human", admin.AccessToken, "", "", nil))
			var memberID string
			for _, member := range members {
				if member.Name == "Shared Worker" {
					memberID = member.ID
				}
			}
			if memberID == "" {
				t.Fatal("SCIM member was not returned by the member list")
			}
			memberPath := spacePath + "/members/" + memberID
			bindings := func() []authorization.Binding {
				t.Helper()
				return employeeLifecycleData[[]authorization.Binding](t, client.send(t, http.MethodGet, memberPath+"/users", admin.AccessToken, "", "", nil))
			}
			initial := bindings()
			if len(initial) != 1 || initial[0].Status != "active" || initial[0].UserID == "" {
				t.Fatal("SCIM member did not begin with one active binding")
			}
			workerUser := initial[0].UserID
			require(client.send(t, http.MethodPatch, memberPath, admin.AccessToken, jsonType, "", map[string]string{"binding_policy": "shared"}), http.StatusOK)
			employeeLifecycleData[authorization.Grant](t, client.send(t, http.MethodPost, spacePath+"/grants", admin.AccessToken, jsonType, "", map[string]any{
				"grantee": map[string]string{"member_id": memberID}, "permissions": []string{"auth.audit:read"}, "scope": "space",
			}))
			prove("members.bindings.create", map[string]any{"space_id": spaceID, "member_id": memberID, "user_id": adminUser})
			require(client.send(t, http.MethodPost, memberPath+"/users", admin.AccessToken, jsonType, "", map[string]string{"user_id": adminUser}), http.StatusOK)

			patchActive := func(active bool, version string) employeeLifecycleResponse {
				t.Helper()
				return client.send(t, http.MethodPatch, scimPath+"/Users/"+worker.ID, directory.Token.Value(), scimType, version, map[string]any{
					"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
					"Operations": []map[string]any{{"op": "replace", "path": "active", "value": active}},
				})
			}
			res = patchActive(false, worker.Meta.Version)
			require(res, http.StatusOK)
			if err := json.Unmarshal(res.body, &worker); err != nil || worker.Active || worker.Meta.Version == "" {
				t.Fatal("SCIM deactivation did not return the inactive user and version")
			}
			if scenario == "single" {
				require(client.send(t, http.MethodPatch, memberPath, admin.AccessToken, jsonType, "", map[string]string{"binding_policy": "single"}), http.StatusOK)
			}
			if scenario == "uncovered" {
				prove("assignment_rights.list", map[string]any{"space_id": spaceID})
				rights := employeeLifecycleData[[]authorization.AssignmentRight](t, client.send(t, http.MethodGet, spacePath+"/assign-rights", admin.AccessToken, "", "", nil))
				revoked := 0
				for _, right := range rights {
					if right.HolderMemberID != owner.ID {
						continue
					}
					prove("assignment_rights.revoke", map[string]any{"space_id": spaceID, "assignment_right_id": right.ID})
					require(client.send(t, http.MethodDelete, spacePath+"/assign-rights/"+right.ID, admin.AccessToken, "", "", nil), http.StatusOK)
					revoked++
				}
				if revoked == 0 {
					t.Fatal("the configurator had no assignment right to revoke")
				}
			}
			audits := func() int {
				t.Helper()
				response := client.send(t, http.MethodGet, spacePath+"/audit-logs?action=scim.user.update", admin.AccessToken, "", "", nil)
				require(response, http.StatusOK)
				var page struct{ Data []json.RawMessage }
				if err := json.Unmarshal(response.body, &page); err != nil {
					t.Fatal(err)
				}
				return len(page.Data)
			}
			priorAudits := audits()
			res = patchActive(true, worker.Meta.Version)
			want := http.StatusOK
			switch scenario {
			case "uncovered":
				want = http.StatusForbidden
			case "single":
				want = http.StatusConflict
			}
			res.requireStatus(t, want)
			current := client.send(t, http.MethodGet, scimPath+"/Users/"+worker.ID, directory.Token.Value(), "", "", nil)
			require(current, http.StatusOK)
			var after scimTestResource
			if err := json.Unmarshal(current.body, &after); err != nil {
				t.Fatal(err)
			}
			states := map[string]string{}
			for _, binding := range bindings() {
				states[binding.UserID] = binding.Status
			}
			if states[adminUser] != "active" {
				t.Error("the independent shared binding changed")
			}
			if scenario == "covered" {
				if !after.Active || after.Meta.Version == worker.Meta.Version || states[workerUser] != "active" || audits() != priorAudits+1 {
					t.Error("covered reactivation did not commit the SCIM user, binding, version and audit")
				}
			} else if after.Active || after.Meta.Version != worker.Meta.Version || states[workerUser] != "revoked" || audits() != priorAudits {
				t.Error("rejected reactivation changed the SCIM user, binding, version or audit")
			}
		})
	}
}
