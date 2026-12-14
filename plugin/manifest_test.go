package plugin_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/plugin"
	"golang.org/x/oauth2"
)

func TestDetachedSignatureAndTrust(t *testing.T) {
	raw := plugin.Example()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := plugin.Sign(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	m, err := plugin.Verify(raw, pub, signature)
	if err != nil || m.ID != "example.login" || m.Capability != plugin.UserAuthentication {
		t.Fatal("could not verify example")
	}
	if _, err := plugin.Verify(append(raw, ' '), pub, signature); err == nil {
		t.Fatal("signature did not cover original bytes")
	}
	if _, err := plugin.Verify(raw, pub[1:], signature); err == nil {
		t.Fatal("accepted wrong key length")
	}
	if _, err := plugin.Verify(raw, pub, signature[1:]); err == nil {
		t.Fatal("accepted truncated signature")
	}
	for _, invalid := range []ed25519.PrivateKey{nil, key[:32], make(ed25519.PrivateKey, 64)} {
		if _, err := plugin.Sign(raw, invalid); err == nil {
			t.Fatal("accepted invalid or inconsistent key")
		}
	}
	invalid := []byte(`{"api_version":"invalid"}`)
	if _, err := plugin.Verify(invalid, pub, ed25519.Sign(key, invalid)); err == nil {
		t.Fatal("signature bypassed validation")
	}
	if _, err := plugin.Sign(invalid, key); err == nil {
		t.Fatal("signed invalid manifest")
	}
	digest := m.TrustDigest()
	m.Version = "2.0.0"
	if len(digest) != 64 || m.TrustDigest() != digest {
		t.Fatal("routine version update changed trust")
	}
	for _, change := range []func(*plugin.Manifest){
		func(m *plugin.Manifest) { m.TokenEndpoint += "/v2" },
		func(m *plugin.Manifest) { m.SubjectField = "email" },
		func(m *plugin.Manifest) { m.Name = "Different" },
		func(m *plugin.Manifest) { m.Scopes = []string{"more"} },
		func(m *plugin.Manifest) { m.AllowedHosts = []string{"other.example.org"} },
		func(m *plugin.Manifest) { m.Capability = "different" },
	} {
		updated := m
		change(&updated)
		if updated.TrustDigest() == digest {
			t.Fatal("security-sensitive edit preserved trust")
		}
	}
}

func TestParseRejectsAmbiguousOrUnsafeInput(t *testing.T) {
	raw := string(plugin.Example())
	mutations := []string{
		"null", "[]", "{}", raw + "{}", strings.Repeat(" ", plugin.MaxManifestSize) + raw, raw + "\xff",
	}
	for _, prefix := range []string{
		`"id":"conflicting",`, `"\u0069d":"conflicting",`, `"ID":"conflicting",`,
		`"client_secret":"sensitive",`, `"issuer":null,`, `"jwks_uri":"",`, `"script":{},`,
		`"issuer":"https://id.example.org",`,
	} {
		mutations = append(mutations, strings.Replace(raw, "{", "{"+prefix, 1))
	}
	for source, replacement := range map[string]string{
		`"id"`: `"ID"`, `"1.0.0"`: `"01.0.0"`, `"S256"`: `"plain"`,
		`"example.login"`: `"../login"`, `"oauth2"`: `"oidc"`,
		`"subject_field": "id"`: `"subject_field": "email"`,
		`"read:user"`:           `"read:user","read:user"`,
		`"id.example.org"`:      `"id.example.org","wildcard.example.org"`,
	} {
		mutations = append(mutations, strings.Replace(raw, source, replacement, 1))
	}
	for _, bad := range []string{
		"http://id.example.org", "https://other.example.org", "https://id.example.org:444",
		"https://id.example.org?ref", "https://id.example.org#", "https://me@id.example.org",
		"https://id.example.org/../token", "https://id.example.org/%74oken",
		"https://id.example.org//token", "https://id.example.org/authorize",
	} {
		mutations = append(mutations, strings.Replace(raw, "https://id.example.org/token", bad, 1))
	}
	for _, bad := range []string{"localhost", "auth.localhost", "127.0.0.1", "[::1]", "*.example.org", "id.example.org.", "intranet.local"} {
		mutations = append(mutations, strings.ReplaceAll(raw, "id.example.org", bad))
	}
	for i, invalid := range mutations {
		if _, err := plugin.Parse([]byte(invalid)); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("unsafe manifest handling at case %d", i)
		}
	}
}

func TestAuthorizationRequestBinding(t *testing.T) {
	m, err := plugin.Parse(plugin.Example())
	if err != nil {
		t.Fatal(err)
	}
	redirect := "https://instance.example.org/callback/source-1"
	state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	for _, protocol := range []string{"oauth2", "oidc"} {
		if protocol == "oidc" {
			m.Protocol, m.SubjectField = "oidc", "sub"
			m.Issuer, m.JWKSURI, m.UserEndpoint = "https://id.example.org", "https://id.example.org/keys", ""
			m.Scopes = []string{"openid", "profile"}
		}
		raw, err := m.AuthorizationURL("client", redirect, state, nonce, verifier)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if u.Scheme+"://"+u.Host+u.Path != m.AuthorizationEndpoint || q.Get("state") != state ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) ||
			q.Get("redirect_uri") != redirect || q.Get("client_id") != "client" || q.Get("response_type") != "code" ||
			q.Get("scope") != strings.Join(m.Scopes, " ") || strings.Contains(raw, verifier) ||
			(protocol == "oidc" && q.Get("nonce") != nonce) || (protocol == "oauth2" && q.Has("nonce")) {
			t.Fatal("authorization request lost its binding")
		}
	}
	for _, invalid := range []string{"http://public.example.org/callback", redirect + "#fragment", redirect + "?source=2", "https://x@instance.example.org/callback"} {
		if _, err := m.AuthorizationURL("client", invalid, state, nonce, verifier); err == nil {
			t.Fatal("invalid redirect URI accepted")
		}
	}
	for _, args := range [][3]string{
		{"", nonce, verifier}, {state, "", verifier}, {state, nonce, "short"}, {state, nonce, state}, {nonce, nonce, verifier},
	} {
		if _, err := m.AuthorizationURL("client", redirect, args[0], args[1], args[2]); err == nil {
			t.Fatal("invalid request binding accepted")
		}
	}
	m.PKCE = "plain"
	if _, err := m.Exchange(t.Context(), "client", "test-secret", redirect, "test-code", nonce, verifier); err == nil {
		t.Fatal("exchange accepted a modified manifest")
	}
}

func TestSchemaMatchesPublishedFields(t *testing.T) {
	schema, err := os.ReadFile("manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if json.Unmarshal(schema, &contract) != nil {
		t.Fatal("invalid schema JSON")
	}
	var manifest map[string]any
	if err := json.Unmarshal(plugin.Example(), &manifest); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"issuer", "jwks_uri", "emails_endpoint"} {
		manifest[field] = "optional"
	}
	if len(manifest) != len(contract.Properties) {
		t.Fatal("manifest/schema field count mismatch")
	}
	for field := range manifest {
		if contract.Properties[field] == nil {
			t.Fatalf("missing schema for %s", field)
		}
	}
	copyOfExample := plugin.Example()
	copyOfExample[0] = '['
	if bytes.Equal(copyOfExample, plugin.Example()) {
		t.Fatal("Example shared mutable storage")
	}
}
