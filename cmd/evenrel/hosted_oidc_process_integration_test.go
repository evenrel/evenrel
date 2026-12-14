//go:build browser

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/pluginhost"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/plugin"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

func TestHostedOIDCThroughPublicProcess(t *testing.T) {
	runHostedOIDCThroughPublicProcess(t, false)
}

func TestHostedOIDCPasskeyThroughPublicProcess(t *testing.T) {
	runHostedOIDCThroughPublicProcess(t, true)
}

func runHostedOIDCThroughPublicProcess(t *testing.T, passkeys bool) {
	t.Helper()
	const jsonType = "application/json"
	edge := httptest.NewUnstartedServer(nil)
	t.Cleanup(edge.Close)
	edge.TLS = &tls.Config{Certificates: []tls.Certificate{hostedLoopbackCertificate(t)}, MinVersion: tls.VersionTLS12}
	issuer := "https://" + strings.Replace(edge.Listener.Addr().String(), "127.0.0.1", "localhost", 1)
	f := startPublicAuthProcess(t, issuer)
	backend, err := url.Parse(f.principalURL)
	if err != nil {
		t.Fatal(err)
	}
	edge.Config.Handler = httputil.NewSingleHostReverseProxy(backend)
	edge.StartTLS()
	if !passkeys {
		installHostedProvider(t, f, issuer)
	}

	received := make(chan url.Values, 2)
	rp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" || r.Referer() != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- r.URL.Query()
		_, _ = io.WriteString(w, "Returned to the relying party.")
	}))
	t.Cleanup(rp.Close)
	redirect := rp.URL + "/callback"

	const approvedEmail = "publisher@example.test"
	const deniedEmail = "reader@example.test"
	publisher := f.registerSpaceAdmin(t, approvedEmail, "Publisher", "publisher")
	reader := f.registerSpaceAdmin(t, deniedEmail, "Reader", "reader")
	clientID, factor := registerHostedRelyingParty(t, f, publisher, redirect)

	ctx := oidc.ClientContext(t.Context(), edge.Client())
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		t.Fatal("discover disposable Auth issuer", err)
	}
	oauth := oauth2.Config{ClientID: clientID, Endpoint: provider.Endpoint(), Scopes: []string{"openid", "email"}, RedirectURL: redirect}
	oauth.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	verifier, nonce, approvedState, deniedState := f.random(), f.random(), f.random(), f.random()
	authorize := func(state string) string {
		return oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	}
	legacy, err := edge.Client().Get(authorize(f.random()))
	if err != nil {
		t.Fatal("read authorization through the JSON client", err)
	}
	_ = legacy.Body.Close()
	if legacy.StatusCode != http.StatusOK || legacy.Header.Get("Content-Type") != jsonType || len(legacy.Cookies()) != 0 {
		t.Fatal("the JSON authorization client did not retain the unbound request flow")
	}

	// The browser runs separately and interacts only with Auth's HTTPS principal
	// listener and the relying party's registered callback.
	spec := "hosted-oidc.spec.ts"
	var credentials, secrets []string
	if passkeys {
		spec = "hosted-passkey.spec.ts"
		expireFirstPasskeyAttempt(t, f)
		f.step(f.principalURL, publisher.token, factor, "me.factors.create", map[string]string{"kind": "passkey", "name": "Browser"})
		credentials = []string{"EVENREL_TEST_ENROLL_TOKEN=" + publisher.token}
		secrets = []string{publisher.token, "[redacted]"}
	} else {
		code := f.nextTOTP(factor)
		credentials = []string{"EVENREL_TEST_APPROVE_PASSWORD=" + publisher.password, "EVENREL_TEST_APPROVE_TOTP=" + code}
		secrets = []string{publisher.password, "[redacted]", code, "[redacted]"}
	}
	browser := exec.CommandContext(t.Context(), "bun", "run", "browser", spec)
	browser.Dir = "../../web"
	browser.Env = append(os.Environ(),
		"EVENREL_TEST_APPROVE_URL="+authorize(approvedState),
		"EVENREL_TEST_APPROVE_EMAIL="+approvedEmail,
		"EVENREL_TEST_DENY_URL="+authorize(deniedState),
		"EVENREL_TEST_DENY_EMAIL="+deniedEmail,
		"EVENREL_TEST_DENY_PASSWORD="+reader.password,
		"EVENREL_TEST_RP_CALLBACK="+redirect,
		"EVENREL_TEST_SERVER_URL="+f.serverURL,
		"EVENREL_TEST_OPS_URL="+f.opsURL,
	)
	browser.Env = append(browser.Env, credentials...)
	output, err := browser.CombinedOutput()
	redact := strings.NewReplacer(append(secrets, reader.password, "[redacted]")...)
	if err != nil {
		t.Fatalf("hosted browser acceptance failed: %v\n%s", err, redact.Replace(string(output)))
	}
	t.Logf("hosted browser acceptance:\n%s", redact.Replace(string(output)))
	callbacks := make(map[string]url.Values, 2)
	for range 2 {
		select {
		case result := <-received:
			callbacks[result.Get("state")] = result
		case <-time.After(time.Second):
			t.Fatal("the relying party did not receive both browser decisions")
		}
	}
	if denied := callbacks[deniedState]; denied.Get("error") != "access_denied" || denied.Get("code") != "" {
		t.Fatal("the relying party did not receive its state and access_denied")
	}
	approved := callbacks[approvedState]
	if approved.Get("code") == "" || approved.Get("error") != "" {
		t.Fatal("the relying party did not receive its state and authorization code")
	}
	if _, err := oauth.Exchange(ctx, approved.Get("code"), oauth2.VerifierOption(f.random())); err == nil {
		t.Fatal("the relying party exchanged a code without the original verifier")
	}
	tokens, err := oauth.Exchange(ctx, approved.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil || tokens.RefreshToken != "" {
		t.Fatal("the relying party could not exchange the browser authorization code")
	}
	rawID, _ := tokens.Extra("id_token").(string)
	identity, err := provider.Verifier(&oidc.Config{ClientID: clientID}).Verify(ctx, rawID)
	if err != nil || identity.Nonce != nonce || identity.Subject != publisher.userID {
		t.Fatal("relying party did not receive the signed OIDC identity, audience and original nonce")
	}
	info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tokens))
	if err != nil || info.Subject != publisher.userID || info.Email != approvedEmail {
		t.Fatal("the approved identity and email were unavailable to the relying party")
	}
	if passkeys {
		for _, action := range []string{"factor.passkey.begin", "factor.passkey.create", "factor.passkey.sign_in"} {
			events := publicProcessData[[]audit.Event](t, f.request(f.peerOpsURL, http.MethodGet,
				"/ops/v1/audit-logs?action="+action, f.operatorToken, "", "", nil, http.StatusOK))
			if len(events) != 1 || events[0].ActorID != publisher.userID || events[0].Outcome != "success" || events[0].Plane != "principal" {
				t.Fatalf("expected one successful %s event for the enrolled user", action)
			}
		}
	}
}

func installHostedProvider(t *testing.T, f *publicAuthProcess, issuer string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := plugin.Example()
	m, err := plugin.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(pub)
	change := func(body pluginhost.Change) pluginhost.Installation {
		t.Helper()
		f.step(f.opsURL, f.operatorToken, f.operatorSecret, "ops.plugins.change", body)
		return publicProcessData[pluginhost.Installation](t, f.request(f.opsURL, http.MethodPost, "/ops/v1/plugins",
			f.operatorToken, "application/json", "", body, http.StatusOK))
	}
	source := change(pluginhost.Change{Action: "install", Manifest: raw, Signature: ed25519.Sign(priv, raw),
		PublicKey: pub, PublisherFingerprint: hex.EncodeToString(fingerprint[:]), TrustDigest: m.TrustDigest(),
		ClientID: "sample", ClientSecret: secret.New(f.random()), CallbackBase: issuer + "/oidc/providers"})
	change(pluginhost.Change{Action: "enable", ID: source.ID, Revision: source.Revision})
}

func registerHostedRelyingParty(t *testing.T, f *publicAuthProcess, publisher processSpaceAdmin, redirect string) (clientID, factor string) {
	t.Helper()
	const jsonType = "application/json"
	f.request(f.principalURL, http.MethodPost, "/v1/spaces/"+publisher.spaceID+"/grants",
		publisher.token, jsonType, "", map[string]any{
			"grantee": map[string]string{"member_id": publisher.memberID}, "permissions": []string{"auth.applications:manage"},
			"scope": "space", "anchor_space_id": publisher.spaceID,
		}, http.StatusOK)
	factor = publisher.enrollTOTP()
	registration := map[string]any{
		"name": "Example Relying Party", "visibility": "private", "redirect_uris": []string{redirect},
		"manifest_permissions": []string{}, "human_oidc_enabled": true,
	}
	proof := maps.Clone(registration)
	proof["space_id"] = publisher.spaceID
	f.step(f.principalURL, publisher.token, factor, "applications.register", proof)
	application := publicProcessData[struct {
		ClientID string `json:"client_id"`
	}](t, f.request(f.principalURL, http.MethodPost, "/v1/spaces/"+publisher.spaceID+"/applications",
		publisher.token, jsonType, "", registration, http.StatusOK))
	return application.ClientID, factor
}

func expireFirstPasskeyAttempt(t *testing.T, f *publicAuthProcess) {
	t.Helper()
	// Only the first challenge per account expires early in the isolated
	// fixture. The browser still creates and signs real WebAuthn credentials.
	owner, err := pgx.Connect(t.Context(), f.database.OwnerURL)
	if err != nil {
		t.Fatal("connect to the isolated passkey test database")
	}
	defer func() { _ = owner.Close(context.Background()) }()
	if _, err := owner.Exec(t.Context(), `CREATE FUNCTION expire_first_passkey_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM sign_in_attempts WHERE method='passkey' AND user_id=NEW.user_id) THEN
				NEW.expires_at = clock_timestamp() - interval '1 second';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER expire_first_passkey_attempt BEFORE INSERT ON sign_in_attempts
		FOR EACH ROW WHEN (NEW.method='passkey') EXECUTE FUNCTION expire_first_passkey_attempt()`); err != nil {
		t.Fatal("configure the isolated passkey expiry fixture")
	}
}

func hostedLoopbackCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate TLS key for the test issuer", err)
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, key.Public(), key)
	if err != nil {
		t.Fatal("generate TLS certificate for the test issuer", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
