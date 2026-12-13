//go:build interop

package protocol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/plane/principal"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/pquerna/otp/totp"
)

func TestKeycloakDirectoryGroupControlsEmployeeSessionAccess(t *testing.T) {
	const adminID = "usr_sso_http_owner"
	const email = "employee@workforce.example.test"
	const jsonType = "application/json"
	const scimType = "application/scim+json"
	ctx := t.Context()
	st, authz, svc, owner, spaceID, _ := newSSOHTTPFixture(t)
	sessions := svc.Sessions
	sessions.Factors = &factor.Service{Store: st, DataKey: svc.DataKey}
	sessions.SpaceSignInPolicy = svc
	svc.StepUp, authz.StepUp = sessions, sessions
	mux := http.NewServeMux()
	(&principal.API{Authorization: authz, Sessions: sessions, Enterprise: svc}).Register(
		humago.New(mux, route.HumaConfig("Directory-authorized workforce", "1")))
	(HTTP{Enterprise: svc}).Register(mux)
	host := httptest.NewTLSServer(route.Middleware(route.Principal, mux))
	t.Cleanup(host.Close)
	callback := host.URL + "/oidc/return"
	issuer, transport := keycloakFixture(t, callback)
	t.Cleanup(transport.CloseIdleConnections)
	svc.HTTPClient = &http.Client{Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}

	admin := authorization.WithHumanActor(ctx, owner.ID, adminID)
	connection, err := svc.CreateConnection(admin, owner.ID, spaceID, enterprise.ConnectionInput{
		Name: "Keycloak Workforce", Provider: "oidc", Issuer: issuer,
		ClientID: keycloakClientID, ClientSecret: keycloakClientSecret, RedirectURI: callback,
	})
	if err != nil {
		t.Fatal(err)
	}
	directory, err := svc.CreateDirectory(admin, owner.ID, spaceID, enterprise.DirectoryInput{
		Name: "Workforce", SSOConnectionID: connection.ID, SSOIdentityClaim: "sub",
	})
	if err != nil {
		t.Fatal(err)
	}
	role, err := authz.CreateRole(admin, owner.ID, spaceID, "Audit readers", "", []string{"auth.audit:read"})
	if err != nil {
		t.Fatal(err)
	}

	client := employeeLifecycleClient{server: host}
	scim := "/scim/v2/" + directory.ID
	provision := func(collection string, payload map[string]any) scimTestResource {
		t.Helper()
		response := client.send(t, http.MethodPost, scim+collection, directory.Token.Value(), scimType, "", payload)
		response.requireStatus(t, http.StatusCreated)
		var resource scimTestResource
		if err := json.Unmarshal(response.body, &resource); err != nil || resource.ID == "" || resource.Meta.Version == "" {
			t.Fatal("SCIM did not return a versioned resource")
		}
		return resource
	}
	client.send(t, http.MethodPost, scim+"/Users", directory.Token.Value(), scimType, "", map[string]any{
		"externalId": "invalid-control", "userName": "bad\x01@example.test", "active": true,
	}).requireStatus(t, http.StatusBadRequest)
	client.send(t, http.MethodPost, scim+"/Users", directory.Token.Value(), scimType, "", map[string]any{
		"externalId": "invalid-email", "userName": "invalid-email@example.test", "active": true,
		"emails": []map[string]string{{"value": "bad\u0085@example.test", "type": "work"}},
	}).requireStatus(t, http.StatusBadRequest)
	employee := provision("/Users", map[string]any{"externalId": keycloakEmployeeID, "userName": email, "displayName": "Workforce Σ employee", "active": true,
		"emails":       []map[string]string{{"value": "directory-contact@example.test", "type": "work"}},
		"phoneNumbers": []map[string]string{{"value": "+1 202 555 0180", "type": "work"}},
	})
	contactUpdate := client.send(t, http.MethodPatch, scim+"/Users/"+employee.ID, directory.Token.Value(), scimType, employee.Meta.Version, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []map[string]any{
			{"op": "replace", "path": `emails[type eq "work"].display`, "value": "Work email"},
			{"op": "replace", "path": `phoneNumbers[type eq "work"].primary`, "value": true},
		},
	})
	contactUpdate.requireStatus(t, http.StatusOK)
	var contacts struct {
		Emails       []enterprise.SCIMEmail
		PhoneNumbers []enterprise.SCIMPhoneNumber
	}
	if err := json.Unmarshal(contactUpdate.body, &contacts); err != nil || contactUpdate.etag == "" || contactUpdate.etag == employee.Meta.Version ||
		len(contacts.Emails) != 1 || contacts.Emails[0].Display != "Work email" || len(contacts.PhoneNumbers) != 1 || !contacts.PhoneNumbers[0].Primary {
		t.Fatal("SCIM contact subattribute update did not preserve the Keycloak employee profile")
	}
	employee.Meta.Version = contactUpdate.etag
	group := provision("/Groups", map[string]any{"externalId": "audit-readers", "displayName": "Audit Σ readers"})

	adminSession, err := sessions.CreateForMember(ctx, adminID, owner.ID, nil, "directory membership test", 1)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := sessions.Factors.BeginTOTP(ctx, adminID, "sso-http-owner@example.test")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	request := authorization.DirectoryGroupGrantRequest(spaceID, directory.ID, group.ID, authorization.GrantInput{RoleID: role.ID})
	client.send(t, http.MethodPost, "/v1/auth/step-up", adminSession.AccessToken, jsonType, "", map[string]any{
		"operation": authorization.DirectoryGroupGrantOperation, "request": request, "mfa_code": code,
	}).requireStatus(t, http.StatusOK)
	space := "/v1/spaces/" + spaceID
	grantPath := space + "/directories/" + directory.ID + "/groups/" + group.ID + "/grants"
	client.send(t, http.MethodPost, grantPath, adminSession.AccessToken, jsonType, "", map[string]string{
		"role_id": role.ID,
	}).requireStatus(t, http.StatusOK)

	login := "/v1/sso/" + connection.ID
	start := employeeLifecycleData[enterprise.StartResult](t, client.send(t, http.MethodGet, login+"/start", "", "", "", nil))
	returned := keycloakAuthorize(t, transport, start.AuthorizationURL, callback, "original")
	signedIn := employeeLifecycleData[account.AuthResult](t, client.send(t, http.MethodPost, login+"/callback", "", jsonType, "", map[string]string{
		"state": returned.Get("state"), "code": returned.Get("code"), "redirect_uri": callback,
	}))
	if signedIn.Tokens == nil || signedIn.User.Email != email {
		t.Fatal("Keycloak login did not establish the SCIM-provisioned identity")
	}
	checkAccess := func(want int) {
		t.Helper()
		client.send(t, http.MethodGet, space+"/audit-logs", signedIn.Tokens.AccessToken, "", "", nil).requireStatus(t, want)
	}
	checkConjunction := func(collection, filter, id string, present bool) {
		t.Helper()
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path, body := scim+"/"+collection, any(nil)
			if method == http.MethodGet {
				path += "?" + url.Values{"filter": {filter}}.Encode()
			} else {
				path += "/.search"
				body = map[string]any{"schemas": []string{scimSearchSchema}, "filter": filter}
			}
			response := client.send(t, method, path, directory.Token.Value(), scimType, "", body)
			response.requireStatus(t, http.StatusOK)
			var page struct {
				Total     int `json:"totalResults"`
				Resources []struct {
					ID string `json:"id"`
				} `json:"Resources"`
			}
			want := 0
			if present {
				want = 1
			}
			if err := json.Unmarshal(response.body, &page); err != nil || page.Total != want || len(page.Resources) != want ||
				present && page.Resources[0].ID != id {
				t.Fatal("Keycloak directory conjunction did not reflect the current membership")
			}
		}
	}
	userFilter := `groups.value eq "` + group.ID + `" and active eq true`
	groupFilter := `members.value eq "` + employee.ID + `" and displayName eq "AUDIT ς READERS"`
	updateGroup := func(version string, want int, operations ...map[string]any) employeeLifecycleResponse {
		t.Helper()
		response := client.send(t, http.MethodPatch, scim+"/Groups/"+group.ID, directory.Token.Value(), scimType, version, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": operations,
		})
		response.requireStatus(t, want)
		return response
	}
	checkAccess(http.StatusForbidden)
	checkConjunction("Users", `displayName eq "WORKFORCE ς EMPLOYEE" and active eq true`, employee.ID, true)
	checkConjunction("Groups", `displayName eq "AUDIT ς READERS"`, group.ID, true)
	checkConjunction("Users", `displayName co "ς EMP"`, employee.ID, true)
	checkConjunction("Groups", `displayName co "ς REA"`, group.ID, true)
	checkConjunction("Users", `displayName sw "WORKFORCE ς" and active eq true`, employee.ID, true)
	checkConjunction("Groups", `displayName ew "ς READERS"`, group.ID, true)
	checkConjunction("Users", "emails.value pr and phoneNumbers.value pr and active eq true", employee.ID, true)
	checkConjunction("Users", `phoneNumbers.value eq "+1 202 555 0180" and active eq true`, employee.ID, true)
	checkConjunction("Users", `phoneNumbers.value eq "+1 202 555 0199"`, employee.ID, false)
	checkConjunction("Users", `emails.type eq "WORK" and phoneNumbers.type eq "work"`, employee.ID, true)
	checkConjunction("Users", `emails[type eq "work" and value eq "directory-contact@example.test"]`, employee.ID, true)
	checkConjunction("Users", `phoneNumbers[type eq "home" and value eq "+1 202 555 0180"]`, employee.ID, false)
	checkConjunction("Users", userFilter, employee.ID, false)
	checkConjunction("Groups", groupFilter, group.ID, false)
	add := map[string]any{"op": "add", "path": scimGroup + ":members", "value": []map[string]string{{"Value": employee.ID, "Type": "user"}}}
	nested := map[string]any{"op": "add", "path": "members", "value": []map[string]string{{"value": employee.ID, "type": "Group"}}}
	updateGroup(group.Meta.Version, http.StatusBadRequest, add, nested)
	checkAccess(http.StatusForbidden)
	admitted := updateGroup(group.Meta.Version, http.StatusOK, add)
	if admitted.etag == "" || admitted.etag == group.Meta.Version {
		t.Fatal("admission did not advance the directory group version")
	}
	checkAccess(http.StatusOK)
	checkConjunction("Users", userFilter, employee.ID, true)
	checkConjunction("Groups", groupFilter, group.ID, true)
	userPath := scim + "/Users/" + employee.ID
	admittedUser := client.send(t, http.MethodGet, userPath, directory.Token.Value(), "", "", nil)
	admittedUser.requireStatus(t, http.StatusOK)
	var membership struct {
		Groups []struct{ Value string }
	}
	if err := json.Unmarshal(admittedUser.body, &membership); err != nil || len(membership.Groups) != 1 ||
		membership.Groups[0].Value != group.ID || admittedUser.etag == employee.Meta.Version {
		t.Fatal("the directory user did not expose the membership that authorized the employee session")
	}
	remove := map[string]any{"op": "remove", "path": scimGroup + ":members[value eq " + strconv.Quote(employee.ID) + "]"}
	updateGroup(group.Meta.Version, http.StatusPreconditionFailed, remove)
	checkAccess(http.StatusOK)
	updateGroup(admitted.etag, http.StatusOK, remove)
	checkAccess(http.StatusForbidden)
	checkConjunction("Users", "emails.value pr and phoneNumbers.value pr and active eq true", employee.ID, true)
	checkConjunction("Users", `phoneNumbers.value eq "+1 202 555 0180" and active eq true`, employee.ID, true)
	checkConjunction("Users", userFilter, employee.ID, false)
	checkConjunction("Groups", groupFilter, group.ID, false)
	departedUser := client.send(t, http.MethodGet, userPath, directory.Token.Value(), "", "", nil)
	departedUser.requireStatus(t, http.StatusOK)
	membership.Groups = nil
	if err := json.Unmarshal(departedUser.body, &membership); err != nil || len(membership.Groups) != 0 ||
		departedUser.etag == "" || departedUser.etag == admittedUser.etag {
		t.Fatal("the directory user retained a stale membership after group removal")
	}
	client.send(t, http.MethodGet, "/v1/me/members", signedIn.Tokens.AccessToken, "", "", nil).requireStatus(t, http.StatusOK)

	var updates int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='scim.group.update'
		AND actor_id=$1 AND resource_id=$2 AND outcome='success'`, directory.ID, group.ID).Scan(&updates); err != nil || updates != 2 {
		t.Fatalf("expected admission and removal audit events, got %d: %v", updates, err)
	}
	client.send(t, http.MethodPost, "/v1/auth/sign-out", signedIn.Tokens.AccessToken, jsonType, "", map[string]any{}).requireStatus(t, http.StatusOK)
	client.send(t, http.MethodGet, "/v1/me/sessions", signedIn.Tokens.AccessToken, "", "", nil).requireStatus(t, http.StatusUnauthorized)
	client.send(t, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": signedIn.Tokens.RefreshToken,
	}).requireError(t, http.StatusBadRequest, "invalid_grant")
	client.send(t, http.MethodGet, "/v1/me/sessions", adminSession.AccessToken, "", "", nil).requireStatus(t, http.StatusOK)
	var logoutAudits int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='auth.session.logout' AND outcome='success'
		AND user_id=$1 AND resource_id=$2 AND space_id IS NULL`, signedIn.User.ID, signedIn.Tokens.SessionID).Scan(&logoutAudits); err != nil || logoutAudits != 1 {
		t.Fatal("the Keycloak employee logout did not commit its account audit")
	}
}
