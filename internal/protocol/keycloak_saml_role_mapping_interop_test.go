//go:build interop

package protocol

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/testcontainers/testcontainers-go"
	"golang.org/x/oauth2"
)

func TestKeycloakWorkforceSAMLUsesCurrentRoleMapping(t *testing.T) {
	ctx := t.Context()
	upstream := &http.Client{Timeout: 15 * time.Second}
	rp := newHumanRPWithWorkforce(t, false, upstream)
	adminPassword := oauth2.GenerateVerifier()
	issuer, transport := keycloakFixture(t, rp.host.URL+"/oidc/upstream", testcontainers.WithEnv(map[string]string{
		"KC_BOOTSTRAP_ADMIN_USERNAME": keycloakFixtureAdmin,
		"KC_BOOTSTRAP_ADMIN_PASSWORD": adminPassword,
	}))
	upstream.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)

	const adminID = "usr_human_rp"
	authz := rp.workforce.Authorization
	space, owner, err := authz.CreateSpace(ctx, adminID, "Workforce SAML Mapping", "workforce-saml-mapping")
	if err != nil {
		t.Fatal(err)
	}
	client := employeeLifecycleClient{server: rp.host}
	base := "/v1/spaces/" + space.ID
	client.send(t, http.MethodPost, base+"/grants", rp.session.AccessToken, "application/json", "", map[string]any{
		"grantee": map[string]string{"member_id": owner.ID}, "permissions": []string{"auth.connections:manage"}, "scope": "space",
	}).requireStatus(t, http.StatusOK)
	actor := authorization.WithHumanActor(ctx, owner.ID, adminID)
	role := func(name, permission string) string {
		t.Helper()
		value, err := authz.CreateRole(actor, owner.ID, space.ID, name, "", []string{permission})
		if err != nil {
			t.Fatal(err)
		}
		return value.ID
	}
	original := role("Original engineering", "auth.members:read")
	replacement := role("Current engineering", "auth.audit:read")
	connection, err := rp.workforce.CreateConnection(actor, owner.ID, space.ID, enterprise.ConnectionInput{
		Name: "Keycloak Workforce SAML", Provider: "saml",
		SAMLMetadata: fetchKeycloakSAMLMetadata(t, upstream, issuer),
		RedirectURI:  rp.host.URL + route.SAMLBrowserCallbackPrefix + "{connection_id}",
		RoleMappings: map[string]string{"engineering": original},
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := registerKeycloakSAMLConnection(t, rp, upstream, issuer, adminPassword, space.ID, connection)
	entity := rp.workforce.Issuer + "/saml/" + connection.ID
	var clients []struct{ ID, ClientID string }
	admin.call(t, http.MethodGet, "/clients?clientId="+url.QueryEscape(entity)+"&exact=true", nil, &clients, http.StatusOK)
	if len(clients) != 1 || clients[0].ID == "" || clients[0].ClientID != entity {
		t.Fatal("Keycloak did not return the registered SAML client")
	}
	admin.call(t, http.MethodPost, "/clients/"+url.PathEscape(clients[0].ID)+"/protocol-mappers/models", map[string]any{
		"name": "workforce-group-paths", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper",
		"config": map[string]string{"attribute.name": keycloakFullGroups, "attribute.nameformat": "Basic", "single": "true", "full.path": "true"},
	}, nil, http.StatusCreated)
	domain, err := rp.workforce.CreateDomain(actor, owner.ID, space.ID,
		enterprise.DomainInput{Domain: "workforce.example.test", ConnectionID: connection.ID, ForceSSO: true})
	if err != nil {
		t.Fatal(err)
	}
	rp.workforce.DNSResolver = employeeDomainResolver{domain.VerificationToken}
	if err := rp.workforce.VerifyDomain(actor, owner.ID, space.ID, domain.ID); err != nil {
		t.Fatal(err)
	}

	login := func(username string) string {
		t.Helper()
		browser := newOIDCBrowser(t, rp)
		verifier, state, nonce := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		path := browser.beginFromAuthorization(t, verifier, state, nonce)
		email := username + "@workforce.example.test"
		identified, _ := browser.request(t, http.MethodPost, path+"/identify", map[string]string{"email": email, "method": "password"}, rp.host.URL, "", http.StatusOK)
		if identified.NextStep != "sso" || identified.SSOConnectionID != connection.ID {
			t.Fatal("employee was not routed to the configured SAML connection")
		}
		keycloakSAMLCallback(t, rp, transport, issuer, connection.RedirectURI, path, username, identified)
		loggedIn, _ := browser.request(t, http.MethodPost, path+"/sso/saml/complete", nil, rp.host.URL, "", http.StatusOK)
		if loggedIn.NextStep != "consent" || loggedIn.Email != email {
			t.Fatal("verified SAML identity did not reach relying party consent")
		}
		decision, _ := browser.request(t, http.MethodPost, path+"/decision", map[string]string{"decision": "approve"}, rp.host.URL, "", http.StatusOK)
		redirect, err := url.Parse(decision.RedirectTo)
		if err != nil || redirect.Scheme+"://"+redirect.Host+redirect.Path != rp.config.RedirectURL || redirect.Query().Get("state") != state {
			t.Fatal("Auth did not return to the registered relying party")
		}
		clientContext := oidc.ClientContext(ctx, rp.host.Client())
		token, err := rp.config.Exchange(clientContext, redirect.Query().Get("code"), oauth2.VerifierOption(verifier))
		if err != nil {
			t.Fatal("relying party could not exchange the authorization code")
		}
		raw, _ := token.Extra("id_token").(string)
		identity, err := rp.provider.Verifier(&oidc.Config{ClientID: rp.config.ClientID}).Verify(clientContext, raw)
		if err != nil || identity.Nonce != nonce || identity.Subject == "" {
			t.Fatal("relying party could not verify the employee identity")
		}
		return identity.Subject
	}
	assertRole := func(user, want, excluded string) {
		t.Helper()
		grants := employeeLifecycleData[[]authorization.Grant](t, client.send(t, http.MethodGet, base+"/grants", rp.session.AccessToken, "", "", nil))
		found := 0
		for _, grant := range grants {
			if grant.RoleID != want && grant.RoleID != excluded {
				continue
			}
			bindings := employeeLifecycleData[[]authorization.Binding](t, client.send(t, http.MethodGet,
				base+"/members/"+grant.GranteeMemberID+"/users", rp.session.AccessToken, "", "", nil))
			for _, binding := range bindings {
				if binding.UserID == user && binding.Status == "active" {
					if grant.RoleID == excluded {
						t.Fatal("the employee received a role from the wrong group attribute")
					}
					found++
				}
			}
		}
		if found != 1 {
			t.Fatalf("expected one mapped role for the signed-in employee, got %d", found)
		}
	}
	first := login("original")
	assertRole(first, original, replacement)

	rp.workforce.Sessions.Factors = &factor.Service{Store: rp.st, DataKey: secret.New(strings.Repeat("d", 32))}
	enrollment, err := rp.workforce.Sessions.Factors.BeginTOTP(ctx, adminID, "rp@example.test")
	if err != nil {
		t.Fatal(err)
	}
	update := keycloakMappingUpdates(t, client, connection, rp.session.AccessToken, enrollment.Secret)
	update(map[string]string{"engineering": replacement}, nil)
	second := login("newcomer")
	assertRole(second, replacement, original)
	claim := keycloakFullGroups
	update(map[string]string{"engineering": replacement, "/engineering": original}, &claim)
	third := login("transferred")
	if first == second || first == third || second == third || login("original") != first {
		t.Fatal("SAML login failed to preserve the distinct account bindings")
	}
	assertRole(third, original, replacement)
	assertRole(first, original, replacement)
	assertRole(second, replacement, original)
}
