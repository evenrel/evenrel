package protocol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
)

func TestRateLimitPreservesProtocolErrorShapes(t *testing.T) {
	err := apierr.WithRetryAfter(apierr.New("rate_limited", "wait"), 1250*time.Millisecond)
	for _, tc := range []struct {
		name  string
		write func(http.ResponseWriter, error)
		body  string
	}{
		{"protocol", writeProtocolErr, `{"error":{"code":"rate_limited","message":"wait"}}`},
		{"oauth", writeStandardOAuthError, `{"error":"rate_limited","error_description":"wait"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			tc.write(response, err)
			if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "2" ||
				strings.TrimSpace(response.Body.String()) != tc.body {
				t.Fatalf("status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
			}
		})
	}
}

func TestWellKnownMetadataEndpoints(t *testing.T) {
	var mux http.ServeMux
	(HTTP{Issuer: "https://auth.test"}).Register(&mux)
	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/openid-configuration",
	} {
		t.Run(path, func(t *testing.T) {
			res := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			mux.ServeHTTP(res, req)
			if res.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", res.Code)
			}
			var body map[string]any
			if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{
				"issuer":                 "https://auth.test",
				"authorization_endpoint": "https://auth.test/oauth/authorize",
				"token_endpoint":         "https://auth.test/oauth/token",
				"jwks_uri":               "https://auth.test/.well-known/jwks.json",
			} {
				if body[key] != want {
					t.Fatalf("%s = %v, want %s", key, body[key], want)
				}
			}
		})
	}
}

func TestTokenEndpointReportsGrantAndServiceErrors(t *testing.T) {
	var mux http.ServeMux
	(HTTP{}).Register(&mux)
	const exchange = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
	for _, tc := range []struct {
		form, code string
		status     int
	}{
		{"", "invalid_request", http.StatusBadRequest},
		{"grant_type=unsupported", "unsupported_grant_type", http.StatusBadRequest},
		{exchange, "invalid_request", http.StatusBadRequest},
		{"grant_type=authorization_code", "temporarily_unavailable", http.StatusServiceUnavailable},
		{"grant_type=refresh_token", "temporarily_unavailable", http.StatusServiceUnavailable},
		{"grant_type=agent_key", "temporarily_unavailable", http.StatusServiceUnavailable},
		{exchange + "&actor_token=test", "temporarily_unavailable", http.StatusServiceUnavailable},
		{exchange + "&agent_key=test", "temporarily_unavailable", http.StatusServiceUnavailable},
	} {
		t.Run(tc.form, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tc.form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, req)
			var body map[string]string
			if res.Code != tc.status || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Pragma") != "no-cache" ||
				json.Unmarshal(res.Body.Bytes(), &body) != nil || len(body) != 2 || body["error"] != tc.code || body["error_description"] == "" {
				t.Fatalf("expected HTTP %d with OAuth error %q and no credentials, got HTTP %d", tc.status, tc.code, res.Code)
			}
		})
	}
}
