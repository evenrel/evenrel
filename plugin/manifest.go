// Package plugin validates signed, declarative EvenRel authentication plugins.
// A signature authenticates bytes. The operator must separately approve the
// publisher, capability, endpoints and identity namespace before execution.
package plugin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	APIVersion         = "evenrel.plugin.v1"
	UserAuthentication = "evenrel.user.authentication.v1"
	MaxManifestSize    = 16 << 10
)

//go:embed example.json
var example string

// Example returns a fresh copy of a valid manifest for a placeholder provider.
func Example() []byte { return []byte(example) }

// Manifest is the entire v1 artifact. Deployment secrets, client IDs and
// callback URLs belong to instance configuration and never to a plugin.
type Manifest struct {
	APIVersion            string   `json:"api_version"`
	ID                    string   `json:"id"`
	Version               string   `json:"version"`
	Name                  string   `json:"name"`
	Capability            string   `json:"capability"`
	Protocol              string   `json:"protocol"`
	PKCE                  string   `json:"pkce"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	Issuer                string   `json:"issuer,omitempty"`
	JWKSURI               string   `json:"jwks_uri,omitempty"`
	UserEndpoint          string   `json:"user_endpoint,omitempty"`
	EmailsEndpoint        string   `json:"emails_endpoint,omitempty"`
	SubjectField          string   `json:"subject_field"`
	Scopes                []string `json:"scopes"`
	AllowedHosts          []string `json:"allowed_hosts"`
}

var (
	errManifest    = errors.New("invalid plugin manifest")
	errSignature   = errors.New("invalid plugin signature")
	idPattern      = regexp.MustCompile(`^[a-z][a-z0-9]*([.-][a-z0-9]+)*$`)
	versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	namePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$`)
	scopePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/-]{0,95}$`)
	hostPattern    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	pathPattern    = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
)

// Parse checks an unsigned manifest. Field names are exact, including case,
// and neither duplicate keys nor extra configuration are accepted.
func Parse(raw []byte) (Manifest, error) {
	if len(raw) > MaxManifestSize || !utf8.Valid(raw) || !json.Valid(raw) {
		return Manifest{}, errManifest
	}
	var m Manifest
	fields := map[string]any{
		"api_version": &m.APIVersion, "id": &m.ID, "version": &m.Version,
		"name": &m.Name, "capability": &m.Capability, "protocol": &m.Protocol,
		"pkce": &m.PKCE, "authorization_endpoint": &m.AuthorizationEndpoint,
		"token_endpoint": &m.TokenEndpoint, "issuer": &m.Issuer, "jwks_uri": &m.JWKSURI,
		"user_endpoint": &m.UserEndpoint, "emails_endpoint": &m.EmailsEndpoint,
		"subject_field": &m.SubjectField, "scopes": &m.Scopes, "allowed_hosts": &m.AllowedHosts,
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return Manifest{}, errManifest
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		field := fields[name]
		if err != nil || !ok || field == nil || decoder.Decode(field) != nil {
			return Manifest{}, errManifest
		}
		if s, ok := field.(*string); ok && *s == "" {
			return Manifest{}, errManifest
		}
		delete(fields, name)
	}
	if err := m.validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Sign signs the original, validated bytes with an Ed25519 publisher key.
func Sign(raw []byte, key ed25519.PrivateKey) ([]byte, error) {
	if _, err := Parse(raw); err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize || !key.Equal(ed25519.NewKeyFromSeed(key.Seed())) {
		return nil, errors.New("invalid plugin signing key")
	}
	return ed25519.Sign(key, raw), nil
}

// Verify checks a detached signature against a previously trusted publisher
// key. Reformatting the JSON, even changing line endings, invalidates it.
func Verify(raw, publicKey, signature []byte) (Manifest, error) {
	if len(raw) > MaxManifestSize || len(publicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(publicKey, raw, signature) {
		return Manifest{}, errSignature
	}
	return Parse(raw)
}

// TrustDigest binds the security review to all manifest fields except version.
// It is not an artifact checksum or an identity source ID. Callers also bind
// the approved key and source configuration separately.
func (m Manifest) TrustDigest() string {
	m.Version = ""
	raw, _ := json.Marshal(m) // Manifest contains only strings and string lists.
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func (m Manifest) validate() error {
	if m.APIVersion != APIVersion || m.Capability != UserAuthentication ||
		len(m.ID) > 96 || !idPattern.MatchString(m.ID) || !versionPattern.MatchString(m.Version) ||
		!namePattern.MatchString(m.Name) || strings.TrimSpace(m.Name) != m.Name {
		return errors.New("invalid plugin metadata or capability")
	}
	if m.PKCE != "S256" || len(m.Scopes) == 0 || len(m.Scopes) > 16 {
		return errors.New("S256 and an explicit scope list are required")
	}
	for i, scope := range m.Scopes {
		if !scopePattern.MatchString(scope) || slices.Contains(m.Scopes[:i], scope) {
			return errors.New("invalid or duplicate plugin scope")
		}
	}
	endpoints := []string{m.AuthorizationEndpoint, m.TokenEndpoint}
	switch m.Protocol {
	case "oidc":
		if m.SubjectField != "sub" || !slices.Contains(m.Scopes, "openid") ||
			m.UserEndpoint != "" || m.EmailsEndpoint != "" {
			return errors.New("invalid OIDC profile")
		}
		endpoints = append(endpoints, m.Issuer, m.JWKSURI)
	case "oauth2":
		if m.SubjectField != "id" || slices.Contains(m.Scopes, "openid") ||
			m.Issuer != "" || m.JWKSURI != "" {
			return errors.New("invalid OAuth profile")
		}
		endpoints = append(endpoints, m.UserEndpoint)
		if m.EmailsEndpoint != "" {
			endpoints = append(endpoints, m.EmailsEndpoint)
		}
	default:
		return errors.New("unsupported authentication protocol")
	}

	hosts := make(map[string]bool)
	for i, endpoint := range endpoints {
		u, err := url.Parse(endpoint)
		if err != nil || !validHost(u.Host) || !validPath(u.Path) ||
			endpoint != "https://"+u.Host+u.Path || slices.Contains(endpoints[:i], endpoint) {
			return errors.New("invalid or repeated plugin endpoint")
		}
		hosts[u.Host] = true
	}
	if len(hosts) != len(m.AllowedHosts) {
		return errors.New("allowed_hosts must match the endpoint hosts")
	}
	for _, host := range m.AllowedHosts {
		if !hosts[host] {
			return errors.New("invalid or duplicate allowed host")
		}
		delete(hosts, host)
	}
	return nil
}

func validHost(host string) bool {
	if len(host) > 253 || !hostPattern.MatchString(host) {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa", ".onion"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

func validPath(p string) bool {
	return len(p) <= 1024 && !strings.Contains(p, "//") && (p == "" || pathPattern.MatchString(p) && (p == "/" || path.Clean(p) == strings.TrimSuffix(p, "/")))
}
