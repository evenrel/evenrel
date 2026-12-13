package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/session"
)

func TestGoSDKUsesLiveDecisionsAcrossOutageAndRevocation(t *testing.T) {
	testSDKLiveDecisions(t, buildSDKConsumer(t, "./testdata/live"))
}

func testSDKLiveDecisions(t *testing.T, binary string, args ...string) {
	t.Helper()
	ctx := t.Context()
	st, authz, member, spaceID, key, sessions := newServerFixture(t)
	issued, err := sessions.CreateForMember(ctx, "usr_server_actor", member.ID, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := sessions.Signer.Verify(issued.AccessToken, time.Now(), security.DefaultApplicationAudience)
	if err != nil {
		t.Fatal(err)
	}
	claims.Audience = "server-test-client"
	token, err := sessions.Signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	apps := &application.Service{Store: st, HMACKeys: [][]byte{[]byte(strings.Repeat("s", 32))}}
	live := sdkAPI(&API{Applications: apps, Authorization: authz, Sessions: sessions})
	unavailable := sdkAPI(&API{Applications: apps, Sessions: sessions})
	var checks atomic.Int32
	server := sdkServer(t, sessions, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/server/v1/authz/check" {
			switch checks.Add(1) {
			case 2:
				unavailable.ServeHTTP(w, r)
				return
			case 3:
				if err := sessions.Revoke(r.Context(), issued.SessionID); err != nil {
					t.Error(err)
				}
			}
		}
		live.ServeHTTP(w, r)
	})
	output := runSDKConsumer(t, binary, map[string]string{
		"Issuer": claims.Issuer, "ClientID": claims.Audience, "Endpoint": server.URL, "APIKey": key,
		"Token": token, "MemberID": member.ID, "SpaceID": spaceID,
	}, args...)
	var count int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs
		WHERE decision_id = $1 AND action = 'authz.check' AND deny_code = 'UNKNOWN_PERMISSION'
		AND member_id = $2 AND space_id = $3`, output, member.ID, spaceID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if checks.Load() != 3 || count != 1 {
		t.Fatalf("single checks = %d, matching denial events = %d", checks.Load(), count)
	}
}

func sdkAPI(api *API) http.Handler {
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("server test", "1.0.0")))
	return route.Middleware(route.Server, mux)
}

func sdkServer(t *testing.T, sessions *session.Service, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("SDK sent an application key to the issuer")
		}
		keys, err := sessions.JWKS(r.Context())
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(keys)
	})
	mux.HandleFunc("/", handler)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// Compile before issuing the short-lived token. A cold module cache should
// not consume the credential's one-minute lifetime.
func buildSDKConsumer(t *testing.T, path string) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "consumer.exe")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binary, path)
	cmd.Dir = filepath.Join("..", "..", "..", "sdk", "go")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build SDK consumer: %v: %s", err, output)
	}
	return binary
}

func runSDKConsumer(t *testing.T, binary string, values map[string]string, args ...string) string {
	t.Helper()
	input, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, args...)
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			t.Fatalf("SDK consumer: %s", exit.Stderr)
		}
		t.Fatal(err)
	}
	return string(output)
}
