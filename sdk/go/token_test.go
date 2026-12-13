package evenrel_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	evenrel "github.com/evenrel/evenrel/sdk/go"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

type testKey struct {
	private *ecdsa.PrivateKey
	public  map[string]string
}

func generate(t *testing.T, kid string) testKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bytes, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return testKey{key, map[string]string{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": kid, "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(bytes[1:33]), "y": base64.RawURLEncoding.EncodeToString(bytes[33:]),
	}}
}

func claims(issuer string) map[string]any {
	return map[string]any{
		"iss": issuer, "aud": "invoice", "sub": "usr_1", "mid": "mem_1", "typ": "user",
		"iat": time.Now().Add(-time.Second).Unix(), "exp": time.Now().Add(time.Minute).Unix(), "jti": "id_1",
	}
}

func (k testKey) sign(t *testing.T, typ string, claims map[string]any) evenrel.Credential {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	headers := jws.NewHeaders()
	if headers.Set("kid", k.public["kid"]) != nil || headers.Set("typ", typ) != nil {
		t.Fatal("could not set protected headers")
	}
	signed, err := jws.Sign(body, jws.WithKey(jwa.ES256(), k.private, jws.WithProtectedHeaders(headers)))
	if err != nil {
		t.Fatal(err)
	}
	return evenrel.Credential(signed)
}

func sendKeys(w http.ResponseWriter, keys ...map[string]string) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

func TestVerifyAccessTokenRequiresCompleteValidClaims(t *testing.T) {
	k := generate(t, "signer")
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/.well-known/jwks.json" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected key discovery request")
		}
		sendKeys(w, k.public)
	}))
	t.Cleanup(s.Close)
	client := clientFor(t, s)
	for _, kind := range []string{"user", "agent"} {
		body := claims(s.URL)
		body["typ"] = kind
		if kind == "agent" {
			body["sub"] = "mem_1"
		}
		got, err := client.VerifyAccessToken(t.Context(), k.sign(t, "at+jwt", body))
		if err != nil || got.MemberID != "mem_1" || got.Type != kind || got.Subject != body["sub"] || !got.ExpiresAt.After(time.Now()) {
			t.Fatalf("valid %s token rejected", kind)
		}
	}
	reject := func(t *testing.T, token evenrel.Credential) {
		t.Helper()
		if identity, err := client.VerifyAccessToken(t.Context(), token); identity != (evenrel.Identity{}) || !errors.Is(err, evenrel.ErrInvalidToken) {
			t.Fatal("invalid identity accepted or unexpected error")
		}
	}
	for _, field := range []string{"iss", "aud", "sub", "jti", "iat", "exp", "typ"} {
		t.Run("missing-"+field, func(t *testing.T) {
			body := claims(s.URL)
			delete(body, field)
			reject(t, k.sign(t, "at+jwt", body))
		})
	}
	for key, value := range map[string]any{
		"iss": "https://another.example.test", "aud": "different", "sub": "", "jti": "", "typ": "application", "mid": 4,
		"exp": time.Now().Unix(), "iat": time.Now().Add(time.Minute).Unix(), "nbf": time.Now().Add(time.Minute).Unix(),
	} {
		t.Run("invalid-"+key, func(t *testing.T) {
			body := claims(s.URL)
			body[key] = value
			reject(t, k.sign(t, "at+jwt", body))
		})
	}
	account := claims(s.URL)
	delete(account, "mid")
	got, err := client.VerifyAccessToken(t.Context(), k.sign(t, "at+jwt", account))
	if err != nil || got.MemberID != "" || got.Type != "user" {
		t.Fatal("a user without a selected member must retain its account identity only")
	}
	agent := claims(s.URL)
	agent["typ"], agent["sub"] = "agent", "mem_other"
	reject(t, k.sign(t, "at+jwt", agent))
	delete(agent, "mid")
	reject(t, k.sign(t, "at+jwt", agent))
	reject(t, k.sign(t, "JWT", claims(s.URL)))
	reject(t, generate(t, "signer").sign(t, "at+jwt", claims(s.URL)))
	reject(t, evenrel.Credential(strings.Repeat("a", 16385)))
	reject(t, "malformed")
}

func TestSigningKeysRefreshOnceUnderConcurrentRotation(t *testing.T) {
	first, next := generate(t, "one"), generate(t, "two")
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			sendKeys(w, first.public)
			return
		}
		sendKeys(w, next.public, first.public)
	}))
	t.Cleanup(s.Close)
	c := clientFor(t, s)
	for _, k := range []testKey{first, next, first} {
		token := k.sign(t, "at+jwt", claims(s.URL))
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				if _, err := c.VerifyAccessToken(t.Context(), token); err != nil {
					t.Error("concurrent verification failed")
				}
			})
		}
		wg.Wait()
	}
	for range 4 {
		token := generate(t, "unknown").sign(t, "at+jwt", claims(s.URL))
		if _, err := c.VerifyAccessToken(t.Context(), token); !errors.Is(err, evenrel.ErrInvalidToken) {
			t.Error("unexpected unknown-key result")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("JWKS requests = %d, want initial and rotation only", calls.Load())
	}
}

func TestRejectUnusableSigningKeys(t *testing.T) {
	for _, tc := range []string{"duplicate", "private", "wrong-algorithm", "wrong-use", "empty", "redirect"} {
		t.Run(tc, func(t *testing.T) {
			k := generate(t, "one")
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch tc {
				case "duplicate":
					sendKeys(w, k.public, k.public)
					return
				case "private":
					k.public["d"] = "AA"
				case "wrong-algorithm":
					k.public["alg"] = "ES384"
				case "wrong-use":
					k.public["use"] = "enc"
				case "empty":
					sendKeys(w)
					return
				case "redirect":
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
					return
				}
				sendKeys(w, k.public)
			}))
			t.Cleanup(s.Close)
			c := clientFor(t, s)
			token := k.sign(t, "at+jwt", claims(s.URL))
			if _, err := c.VerifyAccessToken(t.Context(), token); !errors.Is(err, evenrel.ErrUnavailable) || calls.Load() != 1 {
				t.Fatal("expected key discovery failure")
			}
		})
	}
}
