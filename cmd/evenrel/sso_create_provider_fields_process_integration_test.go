package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/enterprise"
)

func TestSSOConnectionProviderFieldsThroughPublicProcesses(t *testing.T) {
	t.Parallel()
	f := startPublicAuthProcess(t, "http://localhost")
	admin := f.registerSpaceAdmin(t, "provider-fields@example.test", "Provider fields", "provider-fields")
	factor := admin.enrollTOTP()
	path := "/v1/spaces/" + admin.spaceID + "/sso-connections"
	post := func(body any, status int) publicProcessResponse {
		t.Helper()
		return f.request(f.peerURL, http.MethodPost, path, admin.token, "application/json", "", body, status)
	}
	reject := func(body any, status int, code string) {
		t.Helper()
		var result struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(post(body, status).body, &result); err != nil || result.Error.Code != code {
			t.Fatalf("SSO connection creation returned error code %q, want %q", result.Error.Code, code)
		}
	}
	rejectNull := func(body map[string]string, field string) {
		t.Helper()
		invalid := make(map[string]any, len(body)+1)
		for key, value := range body {
			invalid[key] = value
		}
		invalid[field] = nil
		reject(invalid, http.StatusBadRequest, "VALIDATION_FAILED")
	}
	digest := func(value string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(value))) }
	prove := func(body map[string]string) {
		t.Helper()
		f.step(f.principalURL, admin.token, factor, "sso_connections.create", map[string]any{
			"operation": "sso_connections.create", "space_id": admin.spaceID,
			"name": body["name"], "provider": body["provider"], "issuer": body["issuer"],
			"client_id": body["client_id"], "redirect_uri": body["redirect_uri"],
			"groups_claim": "", "role_mappings": nil, "covers_subtree": false,
			"client_secret_digest": digest(body["client_secret"]), "saml_metadata_digest": digest(body["saml_metadata"]),
		})
	}
	assertCreated := func(body map[string]string, issuer, clientID string) {
		t.Helper()
		response := post(body, http.StatusOK)
		connection := publicProcessData[enterprise.Connection](t, response)
		if connection.ID == "" || connection.SpaceID != admin.spaceID || connection.Name != body["name"] ||
			connection.Provider != body["provider"] || connection.Issuer != issuer || connection.ClientID != clientID ||
			connection.RedirectURI != body["redirect_uri"] || response.etag == "" {
			t.Fatal("unexpected SSO connection configuration or version")
		}
		if bytes.Contains(response.body, []byte(`"client_secret"`)) || bytes.Contains(response.body, []byte(`"saml_metadata"`)) {
			t.Fatal("SSO connection creation disclosed credential or metadata")
		}
	}

	const entityID = "https://localhost/saml/fixture-entity"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate disposable SAML signer", err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal("generate disposable SAML certificate", err)
	}
	certificate := base64.StdEncoding.EncodeToString(der)
	metadata := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `">
<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>
<X509Certificate>` + certificate + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://localhost/saml/sso"/>
</IDPSSODescriptor></EntityDescriptor>`
	saml := map[string]string{
		"name": "Metadata only", "provider": "saml", "saml_metadata": metadata,
		"redirect_uri": "https://localhost/saml/acs",
	}
	reject(saml, http.StatusForbidden, "STEP_UP_REQUIRED")
	prove(saml)
	providerFields := []string{"issuer", "client_id", "client_secret"}
	for _, field := range providerFields {
		rejectNull(saml, field)
	}
	changed := maps.Clone(saml)
	changed["saml_metadata"] = strings.Replace(metadata, entityID, entityID+"-changed", 1)
	reject(changed, http.StatusForbidden, "STEP_UP_REQUIRED")
	for field, value := range map[string]string{
		"client_secret": f.random(), "token_endpoint_auth_method": "client_secret_basic", "issuer": entityID + "-mismatched",
	} {
		mixed := maps.Clone(saml)
		mixed[field] = value
		reject(mixed, http.StatusBadRequest, "validation_failed")
	}
	assertCreated(saml, entityID, entityID)
	reject(saml, http.StatusForbidden, "STEP_UP_REQUIRED")

	legacy := maps.Clone(saml)
	legacy["name"] = "Legacy SAML fields"
	prove(legacy)
	legacy["issuer"], legacy["client_id"], legacy["client_secret"] = "", "", ""
	assertCreated(legacy, entityID, entityID)

	oidc := map[string]string{
		"name": "OIDC workforce", "provider": "oidc", "issuer": "https://idp.example.test",
		"client_id": "workforce-client", "client_secret": f.random(), "redirect_uri": "https://localhost/oidc/callback",
	}
	prove(oidc)
	for _, field := range providerFields {
		incomplete := maps.Clone(oidc)
		delete(incomplete, field)
		reject(incomplete, http.StatusBadRequest, "VALIDATION_FAILED")
		rejectNull(oidc, field)
	}
	invalidIssuer := maps.Clone(oidc)
	invalidIssuer["issuer"] = "http://idp.example.test"
	reject(invalidIssuer, http.StatusBadRequest, "validation_failed")
	assertCreated(oidc, oidc["issuer"], oidc["client_id"])
}
