//go:build interop && monitoring

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const monitoringRealm = "certificate-monitoring"

type monitoringKeycloak struct {
	client               *http.Client
	base, token, realmID string
	expiry               time.Time
}

type monitoringKeycloakComponent struct {
	ID           string              `json:"id,omitempty"`
	ParentID     string              `json:"parentId"`
	Name         string              `json:"name"`
	ProviderID   string              `json:"providerId"`
	ProviderType string              `json:"providerType"`
	Config       map[string][]string `json:"config"`
}

func startMonitoringKeycloak(t *testing.T, password string) monitoringKeycloak {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate the disposable Keycloak HTTPS key")
	}
	tlsCert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, keyPEM := monitoringCertificate(t, tlsCert, key.Public(), key)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("trust the disposable Keycloak HTTPS certificate")
	}
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	const username, port = "monitoring-admin", "8443/tcp"
	idp := runSAMLMonitoringContainer(t, "quay.io/keycloak/keycloak:26.8.1",
		testcontainers.WithCmd("start-dev", "--http-enabled=false", "--hostname-strict=false",
			"--https-certificate-file=/tmp/https.crt", "--https-certificate-key-file=/tmp/https.key"),
		testcontainers.WithFiles(
			testcontainers.ContainerFile{Reader: bytes.NewReader(cert), ContainerFilePath: "/tmp/https.crt", FileMode: 0444},
			testcontainers.ContainerFile{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/tmp/https.key", FileMode: 0444}),
		testcontainers.WithEnv(map[string]string{"KC_BOOTSTRAP_ADMIN_USERNAME": username, "KC_BOOTSTRAP_ADMIN_PASSWORD": password}),
		testcontainers.WithExposedPorts(port),
		testcontainers.WithHostConfigModifier(func(config *container.HostConfig) {
			config.PortBindings = network.PortMap{network.MustParsePort(port): {{HostIP: netip.MustParseAddr("127.0.0.1")}}}
		}),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/realms/master/.well-known/openid-configuration").
			WithPort(port).WithTLS(true, tlsConfig).WithStartupTimeout(90*time.Second)))
	base, err := idp.PortEndpoint(t.Context(), port, "https")
	if err != nil {
		t.Fatal("resolve the disposable Keycloak HTTPS listener")
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true}
	t.Cleanup(transport.CloseIdleConnections)
	k := monitoringKeycloak{client: &http.Client{Transport: transport, Timeout: 12 * time.Second}, base: base, expiry: now.Add(4 * time.Hour)}
	var credentials struct {
		AccessToken string `json:"access_token"`
	}
	k.request(t, http.MethodPost, "/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {username}, "password": {password},
	}, &credentials, http.StatusOK)
	if credentials.AccessToken == "" {
		t.Fatal("Keycloak did not return a disposable administrator token")
	}
	k.token = credentials.AccessToken
	k.request(t, http.MethodPost, "/admin/realms", map[string]any{"realm": monitoringRealm, "enabled": true}, nil, http.StatusCreated)
	var realm struct{ ID string }
	k.admin(t, http.MethodGet, "", nil, &realm, http.StatusOK)
	if realm.ID == "" {
		t.Fatal("Keycloak did not return the disposable realm identifier")
	}
	k.realmID = realm.ID

	var keys struct {
		Active map[string]string
		Keys   []struct{ KID, ProviderID string }
	}
	k.admin(t, http.MethodGet, "/keys", nil, &keys, http.StatusOK)
	var defaultProvider string
	for _, signer := range keys.Keys {
		if signer.KID == keys.Active["RS256"] {
			defaultProvider = signer.ProviderID
			break
		}
	}
	if defaultProvider == "" {
		t.Fatal("Keycloak did not return its default signing provider")
	}
	expiringKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("generate the temporary SAML signing key")
	}
	expiringCert := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: k.expiry,
		Subject: pkix.Name{CommonName: monitoringRealm}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	signingCert, signingKey := monitoringCertificate(t, expiringCert, expiringKey.Public(), expiringKey)
	k.addSigner(t, "rsa", "expiring", "2000", map[string][]string{
		"privateKey": {string(signingKey)}, "certificate": {string(signingCert)},
	})
	path := "/components/" + url.PathEscape(defaultProvider)
	var component monitoringKeycloakComponent
	k.admin(t, http.MethodGet, path, nil, &component, http.StatusOK)
	component.Config["enabled"] = []string{"false"}
	k.admin(t, http.MethodPut, path, component, nil, http.StatusNoContent)
	return k
}

func monitoringCertificate(t *testing.T, cert *x509.Certificate, public, private any) ([]byte, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal("create disposable Keycloak certificate")
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal("encode disposable Keycloak key")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

func (k monitoringKeycloak) addSigner(t *testing.T, provider, name, priority string, config map[string][]string) {
	t.Helper()
	config["priority"] = []string{priority}
	config["active"] = []string{"true"}
	config["enabled"] = []string{"true"}
	config["algorithm"] = []string{"RS256"}
	k.admin(t, http.MethodPost, "/components", monitoringKeycloakComponent{
		ParentID: k.realmID, Name: name, ProviderID: provider, ProviderType: "org.keycloak.keys.KeyProvider", Config: config,
	}, nil, http.StatusCreated)
}

func (k monitoringKeycloak) metadata(t *testing.T) string {
	t.Helper()
	var metadata string
	k.request(t, http.MethodGet, "/realms/"+monitoringRealm+"/protocol/saml/descriptor", nil, &metadata, http.StatusOK)
	return metadata
}

func (k monitoringKeycloak) admin(t *testing.T, method, path string, input, output any, status int) {
	t.Helper()
	k.request(t, method, "/admin/realms/"+monitoringRealm+path, input, output, status)
}

func (k monitoringKeycloak) request(t *testing.T, method, path string, input, output any, status int) {
	t.Helper()
	var body io.Reader
	var contentType string
	switch payload := input.(type) {
	case nil:
	case url.Values:
		body, contentType = strings.NewReader(payload.Encode()), "application/x-www-form-urlencoded"
	default:
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal("encode Keycloak request")
		}
		body, contentType = bytes.NewReader(data), "application/json"
	}
	request, err := http.NewRequestWithContext(t.Context(), method, k.base+path, body)
	if err != nil {
		t.Fatal("construct Keycloak request")
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if strings.HasPrefix(path, "/admin/") {
		request.Header.Set("Authorization", "Bearer "+k.token)
	}
	response, err := k.client.Do(request)
	if err != nil {
		t.Fatalf("perform Keycloak request %s %s: %v", method, path, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != status {
		t.Fatalf("Keycloak %s %s returned HTTP %d, want %d", method, path, response.StatusCode, status)
	}
	switch dst := output.(type) {
	case nil:
	case *string:
		raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil || len(raw) == 0 {
			t.Fatal("read Keycloak metadata")
		}
		*dst = string(raw)
	default:
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(dst); err != nil {
			t.Fatal("decode Keycloak response")
		}
	}
}
