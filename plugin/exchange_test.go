package plugin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"golang.org/x/oauth2"
)

type providerStub func(req *http.Request) (*http.Response, error)

func (f providerStub) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}
}

func testManifest(t *testing.T) Manifest {
	t.Helper()
	m, err := Parse(Example())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const callback = "https://instance.example.org/callback/example"

func TestOAuthExchange(t *testing.T) {
	m := testManifest(t)
	m.EmailsEndpoint = "https://id.example.org/emails"
	verifier := oauth2.GenerateVerifier()
	for _, tc := range []struct {
		name    string
		user    string
		emails  string
		subject string
		email   string
	}{
		{"precise identifier", `{"id":9007199254740993,"name":"User","login":"mutable"}`, `[{"email":"other@example.org","verified":true},{"email":"a@example.org","primary":true,"verified":true}]`, "9007199254740993", "a@example.org"},
		{"unverified", `{"id":23,"email":"hint@example.org"}`, `[{"email":"a@example.org","primary":true}]`, "23", ""},
		{"email API unavailable", `{"id":23}`, "", "23", ""},
		{"no email", `{"id":42}`, "[]", "42", ""},
		{"no id", `{"login":"mutable","email":"a@example.org"}`, "", "", ""},
		{"wrong field case", `{"ID":23}`, "", "", ""},
		{"duplicate identifier", `{"id":23,"id":24}`, "", "", ""},
		{"duplicate email flag", `{"id":23}`, `[{"email":"a@example.org","primary":true,"verified":false,"verified":true}]`, "23", ""},
		{"string id", `{"id":"23"}`, "", "", ""},
		{"negative id", `{"id":-23}`, "", "", ""},
		{"zero id", `{"id":0}`, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := providerStub(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Accept") != "application/json" {
					t.Error("missing JSON negotiation")
				}
				if req.URL.String() == m.TokenEndpoint {
					defer func() { _ = req.Body.Close() }()
					if req.Method != "POST" || req.Header.Get("Authorization") != "" || req.ParseForm() != nil ||
						req.PostForm.Get("code_verifier") != verifier || req.PostForm.Get("redirect_uri") != callback ||
						req.PostForm.Get("client_secret") != "test-secret" || req.PostForm.Get("client_id") != "client" ||
						req.PostForm.Get("grant_type") != "authorization_code" || req.PostForm.Get("code") != "code" {
						t.Error("token request not properly bound")
					}
					return response(200, `{"access_token":"fixture","token_type":"bearer"}`), nil
				}
				if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer fixture" || req.URL.RawQuery != "" {
					t.Error("unexpected profile request")
				}
				switch req.URL.String() {
				case m.UserEndpoint:
					return response(200, tc.user), nil
				case m.EmailsEndpoint:
					if tc.emails == "" {
						return response(403, ""), nil
					}
					return response(200, tc.emails), nil
				default:
					t.Error("unexpected endpoint")
					return nil, errProvider
				}
			})
			id, err := m.exchange(t.Context(), transport, "client", "test-secret", callback, "code", "", verifier)
			if (err == nil) != (tc.subject != "") || id.Subject != tc.subject || id.Email != tc.email || id.EmailVerified != (tc.email != "") {
				t.Fatalf("unexpected identity or error %v", err)
			}
		})
	}
}

func TestOIDCExchange(t *testing.T) {
	m := testManifest(t)
	m.Protocol, m.SubjectField, m.Scopes = "oidc", "sub", []string{"openid"}
	m.Issuer, m.JWKSURI, m.UserEndpoint = "https://id.example.org", "https://id.example.org/keys", ""
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.Import(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := json.Marshal(map[string]any{"keys": []jwk.Key{pub}})
	if err != nil {
		t.Fatal(err)
	}
	nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	for _, tc := range []struct {
		name  string
		field string
		value any
	}{
		{"valid", "", ""},
		{"wrong issuer", "iss", "https://different.example.org"},
		{"wrong client", "aud", "different"},
		{"extra audience", "aud", []string{"client", "different"}},
		{"other authorized party", "azp", "different"},
		{"wrong nonce", "nonce", "other"},
		{"conflicting subject", "SUB", "other"},
		{"missing subject", "sub", ""},
		{"invalid access token hash", "at_hash", "invalid"},
		{"expired", "exp", time.Now().Add(-time.Minute).Unix()},
		{"future issued", "iat", time.Now().Add(time.Hour).Unix()},
		{"wrong signature", "signature", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"iss": m.Issuer, "aud": "client", "azp": "client", "sub": "pairwise-123", "nonce": nonce,
				"iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix(), "name": "Sample", "email": "a@example.org", "email_verified": true}
			signingKey := key
			if tc.field == "signature" {
				var err error
				signingKey, err = rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
			} else if tc.field != "" {
				claims[tc.field] = tc.value
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			token, err := jws.Sign(payload, jws.WithKey(jwa.RS256(), signingKey))
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(map[string]string{"token_type": "Bearer", "access_token": "fixture", "id_token": string(token)})
			if err != nil {
				t.Fatal(err)
			}
			transport := providerStub(func(req *http.Request) (*http.Response, error) {
				switch req.URL.String() {
				case m.TokenEndpoint:
					defer func() { _ = req.Body.Close() }()
					return response(200, string(data)), nil
				case m.JWKSURI:
					if req.Header.Get("Authorization") != "" || req.Method != "GET" {
						t.Error("JWKS received credentials")
					}
					return response(200, string(keys)), nil
				default:
					t.Error("unexpected endpoint")
					return nil, errProvider
				}
			})
			result, err := m.exchange(t.Context(), transport, "client", "test-secret", callback, "code", nonce, verifier)
			if tc.field == "" {
				if err != nil || result != (Identity{Subject: "pairwise-123", Email: "a@example.org", Name: "Sample", EmailVerified: true}) {
					t.Fatalf("valid identity refused: %v", err)
				}
			} else if err == nil || result != (Identity{}) {
				t.Fatal("accepted invalid identity")
			}
		})
	}
}

func TestOutboundRestrictions(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "0.1.2.3", "100.100.100.200", "10.2.3.4", "192.168.0.1", "169.254.169.254", "168.63.129.16", "224.1.2.3", "240.0.1.1", "::1", "::ffff:127.0.0.1", "fe80::1", "fc00::1", "64:ff9b::a00:1", "2001:db8::1", "2002::1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Fatalf("accepted reserved address %s", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIP(netip.MustParseAddr(ip)) {
			t.Fatal("rejected public address")
		}
	}
	m := testManifest(t)
	for _, bad := range []*http.Response{
		response(307, ""), response(400, "sensitive"), response(200, strings.Repeat("sensitive", maxResponseSize/8+1)),
		response(200, `{"error":"sensitive"}`),
	} {
		calls := 0
		transport := providerStub(func(req *http.Request) (*http.Response, error) {
			calls++
			defer func() { _ = req.Body.Close() }()
			bad.Header.Set("Location", m.UserEndpoint)
			return bad, nil
		})
		_, err := m.exchange(t.Context(), transport, "client", "test-secret", callback, "code", "", oauth2.GenerateVerifier())
		if err == nil || strings.Contains(err.Error(), "sensitive") || calls != 1 {
			t.Fatal("response leaked, retried or redirected")
		}
	}
}

func TestTLSAuthorizationCodeExchange(t *testing.T) {
	m, err := Parse([]byte(strings.ReplaceAll(string(Example()), "id.example.org", "id.example.com")))
	if err != nil {
		t.Fatal(err)
	}
	verifier := oauth2.GenerateVerifier()
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "id.example.com" || r.TLS == nil || r.TLS.ServerName != "id.example.com" {
			t.Error("TLS or provider host mismatch")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.RequestURI() {
		case "/token":
			if r.Method != "POST" || r.PostFormValue("code_verifier") != verifier || r.PostFormValue("redirect_uri") != callback {
				t.Error("unbound code exchange")
			}
			_, _ = io.WriteString(w, `{"access_token":"fixture","token_type":"Bearer"}`)
		case "/user":
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture" {
				t.Error("wrong profile credentials")
			}
			_, _ = io.WriteString(w, `{"id":43,"name":"User"}`)
		default:
			t.Error("unexpected provider request")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	// Only the test dialer and test CA differ from the production transport.
	transport := providerTransport()
	transport.TLSClientConfig.RootCAs = upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	result, err := m.exchange(t.Context(), transport, "client", "test-secret", callback, "code", "", verifier)
	if err != nil || result.Subject != "43" || result.Email != "" {
		t.Fatalf("TLS exchange failed: %v", err)
	}
}
