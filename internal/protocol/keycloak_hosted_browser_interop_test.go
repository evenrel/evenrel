//go:build interop && browser

package protocol

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/russellhaering/gosaml2"
	"github.com/testcontainers/testcontainers-go"
	"golang.org/x/oauth2"
)

func TestHostedWorkforceOIDCReturnsFromKeycloak(t *testing.T) {
	testHostedWorkforceReturnsFromKeycloak(t, "", true)
}

func TestHostedWorkforceSAMLReturnsFromKeycloak(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			testHostedWorkforceReturnsFromKeycloak(t, method, true)
		})
	}
}

func TestHostedWorkforceOptionalSignInFromKeycloak(t *testing.T) {
	for _, provider := range []struct {
		name       string
		samlMethod string
	}{{"OIDC", ""}, {"SAML", http.MethodPost}} {
		t.Run(provider.name, func(t *testing.T) {
			t.Parallel()
			testHostedWorkforceReturnsFromKeycloak(t, provider.samlMethod, false)
		})
	}
}

const (
	hostedWorkforceUnverifiedDomain = "unverified.workforce.example.test"
	hostedWorkforceDisabledDomain   = "disabled.workforce.example.test"
)

func testHostedWorkforceReturnsFromKeycloak(t *testing.T, samlMethod string, forceSSO bool) {
	t.Helper()
	received := make(chan url.Values, 1)
	relyingParty := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" || r.Referer() != "" {
			http.Error(w, "unexpected callback", http.StatusBadRequest)
			return
		}
		select {
		case received <- r.URL.Query():
			_, _ = io.WriteString(w, "Returned to the workforce application.")
		default:
			http.Error(w, "callback already received", http.StatusConflict)
		}
	}))
	t.Cleanup(relyingParty.Close)
	callback := strings.Replace(relyingParty.URL, "127.0.0.1", "localhost", 1) + "/callback"
	upstreamClient := &http.Client{Timeout: 15 * time.Second}
	rp := newHumanRPWithCallback(t, true, upstreamClient, callback)
	var options []testcontainers.ContainerCustomizer
	var adminPassword string
	if samlMethod != "" {
		adminPassword = oauth2.GenerateVerifier()
		options = append(options, testcontainers.WithEnv(map[string]string{
			"KC_BOOTSTRAP_ADMIN_USERNAME": keycloakFixtureAdmin,
			"KC_BOOTSTRAP_ADMIN_PASSWORD": adminPassword,
		}))
	}
	issuer, transport := keycloakFixture(t, rp.host.URL+"/oidc/upstream", options...)
	upstreamClient.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)
	idp, err := url.Parse(issuer)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the test IdP on a different browser site from the Auth issuer.
	idp.Host = net.JoinHostPort("localhost", idp.Port())
	issuer = idp.String()
	const email = "original@workforce.example.test"
	provisionHostedWorkforce(t, rp, issuer, email, samlMethod, adminPassword, forceSSO)

	config := rp.config
	config.Scopes = []string{"openid", "email"}
	state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	spec := "workforce-oidc.spec.ts"
	if samlMethod != "" {
		spec = "workforce-saml.spec.ts"
	}
	command := exec.CommandContext(t.Context(), "bun", "run", "browser", spec, "--output", t.TempDir())
	command.Dir = "../../web"
	command.Env = append(os.Environ(),
		"EVENREL_TEST_WORKFORCE_URL="+config.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)),
		"EVENREL_TEST_WORKFORCE_IDP="+issuer,
		"EVENREL_TEST_WORKFORCE_EMAIL="+email,
		"EVENREL_TEST_WORKFORCE_USER=original",
		"EVENREL_TEST_WORKFORCE_PASSWORD="+keycloakUserPassword,
		"EVENREL_TEST_WORKFORCE_SAML_METHOD="+samlMethod,
		fmt.Sprintf("EVENREL_TEST_WORKFORCE_FORCE_SSO=%t", forceSSO),
		"EVENREL_TEST_WORKFORCE_UNVERIFIED_EMAIL=employee@"+hostedWorkforceUnverifiedDomain,
		"EVENREL_TEST_WORKFORCE_DISABLED_EMAIL=employee@"+hostedWorkforceDisabledDomain,
	)
	output, err := command.CombinedOutput()
	browserReport := strings.ReplaceAll(string(output), keycloakUserPassword, "[redacted]")
	if err != nil {
		t.Fatalf("workforce Chromium acceptance: %v\n%s", err, browserReport)
	}
	t.Log(browserReport)

	var returned url.Values
	select {
	case returned = <-received:
	default:
		t.Fatal("the relying party did not receive the original browser")
	}
	if returned.Get("state") != state || returned.Get("code") == "" || returned.Get("error") != "" {
		t.Fatal("the callback did not contain the original state and code")
	}
	ctx := oidc.ClientContext(t.Context(), rp.host.Client())
	tokens, err := config.Exchange(ctx, returned.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatal("the relying party could not exchange the code with PKCE")
	}
	signed, _ := tokens.Extra("id_token").(string)
	idToken, err := rp.provider.Verifier(&oidc.Config{ClientID: config.ClientID}).Verify(ctx, signed)
	if err != nil || idToken.Nonce != nonce {
		t.Fatal("the relying party did not receive a verified ID token with the original nonce")
	}
	info, err := rp.provider.UserInfo(ctx, oauth2.StaticTokenSource(tokens))
	if err != nil || info.Subject != idToken.Subject || info.Email != email || !info.EmailVerified {
		t.Fatal("the token did not identify the Keycloak employee")
	}
}

func provisionHostedWorkforce(t *testing.T, rp *humanRP, issuer, email, samlMethod, adminPassword string, forceSSO bool) {
	t.Helper()
	claims, err := rp.workforce.Sessions.VerifyAccess(t.Context(), rp.session.AccessToken)
	if err != nil || claims.SpaceID == "" || claims.MemberID == "" {
		t.Fatal("publisher fixture did not provide a Space and member")
	}
	space := claims.SpaceID
	path := "/v1/spaces/" + space
	rp.publisherPost(t, path+"/grants", map[string]any{
		"grantee": map[string]string{"member_id": claims.MemberID}, "permissions": []string{"auth.connections:manage"},
		"scope": "space", "anchor_space_id": space,
	}, nil)
	stepAt := time.Now().UTC().Truncate(30 * time.Second).Add(30 * time.Second)
	step := func(operation string, proof any) {
		t.Helper()
		timer := time.NewTimer(time.Until(stepAt))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-t.Context().Done():
			t.Fatal("timed out waiting for a fresh publisher TOTP step")
		}
		rp.provePublisherRequest(t, operation, proof, stepAt)
		stepAt = stepAt.Add(30 * time.Second)
	}
	const name = "Workforce Keycloak"
	redirect := rp.host.URL + "/oidc/upstream"
	proof := map[string]any{
		"operation": "sso_connections.create", "space_id": space, "name": name, "provider": "oidc",
		"issuer": issuer, "client_id": keycloakClientID, "redirect_uri": redirect, "groups_claim": "", "role_mappings": nil,
		"client_secret_digest": fmt.Sprintf("%x", sha256.Sum256([]byte(keycloakClientSecret))),
		"saml_metadata_digest": fmt.Sprintf("%x", sha256.Sum256(nil)), "covers_subtree": false,
		"token_endpoint_auth_method": "client_secret_basic",
	}
	input := map[string]any{
		"name": name, "provider": "oidc", "issuer": issuer, "client_id": keycloakClientID,
		"client_secret": keycloakClientSecret, "redirect_uri": redirect, "token_endpoint_auth_method": "client_secret_basic",
	}
	claim := "sub"
	if samlMethod != "" {
		metadata := fetchKeycloakSAMLMetadata(t, rp.workforce.HTTPClient, issuer)
		if samlMethod == http.MethodPost {
			metadata = keycloakPOSTOnlyMetadata(t, metadata)
		}
		redirect = rp.host.URL + route.SAMLBrowserCallbackPrefix + "{connection_id}"
		input = map[string]any{"name": name, "provider": "saml", "saml_metadata": metadata, "redirect_uri": redirect}
		proof = map[string]any{
			"operation": "sso_connections.create", "space_id": space, "name": name, "provider": "saml",
			"issuer": "", "client_id": "", "redirect_uri": redirect, "groups_claim": "", "role_mappings": nil,
			"client_secret_digest": fmt.Sprintf("%x", sha256.Sum256(nil)),
			"saml_metadata_digest": fmt.Sprintf("%x", sha256.Sum256([]byte(metadata))), "covers_subtree": false,
		}
		claim = keycloakSAMLDirectoryClaim
	}
	step("sso_connections.create", proof)
	var connection struct{ Data enterprise.Connection }
	rp.publisherPost(t, path+"/sso-connections", input, &connection)

	client := employeeLifecycleClient{server: rp.host}
	if samlMethod != "" {
		step("sso_connections.get", enterprise.ConnectionDetailRequest(space, connection.Data.ID))
		detail := keycloakInteropData[enterprise.ConnectionDetail](t, "SP metadata export",
			client.send(t, http.MethodGet, path+"/sso-connections/"+connection.Data.ID, rp.session.AccessToken, "", "", nil))
		registerKeycloakSAMLClient(t, rp.workforce.HTTPClient, issuer, adminPassword, detail.SAMLSPMetadata,
			rp.host.URL+"/saml/"+connection.Data.ID, connection.Data.RedirectURI)
	}

	createDomain := func(name string, force bool) enterprise.Domain {
		t.Helper()
		step("domains.create", map[string]any{
			"operation": "domains.create", "space_id": space, "domain": name,
			"connection_id": connection.Data.ID, "force_sso": force, "covers_subtree": false,
		})
		var result struct{ Data enterprise.Domain }
		rp.publisherPost(t, path+"/domains", map[string]any{
			"domain": name, "connection_id": connection.Data.ID, "force_sso": force,
		}, &result)
		return result.Data
	}
	verifyDomain := func(domain enterprise.Domain) {
		t.Helper()
		rp.workforce.DNSResolver = employeeDomainResolver{domain.VerificationToken}
		step("domains.verify", map[string]any{
			"operation": "domains.verify", "space_id": space, "domain_id": domain.ID,
		})
		rp.publisherPost(t, path+"/domains/"+domain.ID+"/verify", nil, nil)
	}
	verifyDomain(createDomain("workforce.example.test", forceSSO))
	if !forceSSO && samlMethod == "" {
		createDomain(hostedWorkforceUnverifiedDomain, false)
		disabled := createDomain(hostedWorkforceDisabledDomain, false)
		verifyDomain(disabled)
		step("domains.delete", map[string]any{
			"operation": "domains.delete", "space_id": space, "domain_id": disabled.ID,
		})
		client.send(t, http.MethodDelete, path+"/domains/"+disabled.ID, rp.session.AccessToken, "", "", nil).requireStatus(t, http.StatusOK)
	}

	step("directories.create", map[string]any{
		"operation": "directories.create", "space_id": space, "name": "Workforce",
		"sso_connection_id": connection.Data.ID, "sso_identity_claim": claim,
	})
	var directory struct{ Data enterprise.Directory }
	rp.publisherPost(t, path+"/directories", map[string]any{
		"name": "Workforce", "sso_connection_id": connection.Data.ID, "sso_identity_claim": claim,
	}, &directory)
	client.send(t, http.MethodPost, "/scim/v2/"+directory.Data.ID+"/Users", directory.Data.Token.Value(), "application/scim+json", "",
		map[string]any{"externalId": keycloakEmployeeID, "userName": email, "displayName": "Workforce Employee", "active": true},
	).requireStatus(t, http.StatusCreated)
}

func keycloakPOSTOnlyMetadata(t *testing.T, metadata string) string {
	t.Helper()
	document := etree.NewDocument()
	if err := document.ReadFromString(metadata); err != nil {
		t.Fatal("invalid Keycloak metadata")
	}
	descriptor := document.FindElement(".//IDPSSODescriptor")
	if descriptor == nil {
		t.Fatal("missing Keycloak IdP descriptor")
	}
	for _, endpoint := range descriptor.SelectElements("SingleSignOnService") {
		if endpoint.SelectAttrValue("Binding", "") == saml2.BindingHttpRedirect {
			descriptor.RemoveChild(endpoint)
		}
	}
	raw, err := document.WriteToString()
	if err != nil {
		t.Fatal("could not serialize Keycloak POST-binding metadata")
	}
	return raw
}
