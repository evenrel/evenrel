package route

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/idempotency"
	"github.com/evenrel/evenrel/internal/requestinfo"
)

func TestServerMiddlewareRejectsBrowserOrigin(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	req := httptest.NewRequest(http.MethodGet, "http://auth.test/server/v1/authz/check", nil)
	req.Header.Set("Origin", "https://app.test")
	res := httptest.NewRecorder()

	Middleware(Server, next).ServeHTTP(res, req)

	if called {
		t.Fatal("server handler ran for a browser-origin request")
	}
	if res.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusForbidden)
	}
	if !strings.Contains(res.Body.String(), "BROWSER_ORIGIN_REJECTED") {
		t.Fatalf("response = %s, want BROWSER_ORIGIN_REJECTED", res.Body.String())
	}
}

func TestPrincipalCORSUsesExplicitOriginPolicy(t *testing.T) {
	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})
	policy := func(_ context.Context, origin string) (bool, error) { return origin == "https://app.test", nil }
	handler := MiddlewareWithOriginPolicy(Principal, next, policy)

	denied := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
	denied.Header.Set("Origin", "https://evil.test")
	deniedResponse := httptest.NewRecorder()
	handler.ServeHTTP(deniedResponse, denied)
	if deniedResponse.Code != http.StatusForbidden || !strings.Contains(deniedResponse.Body.String(), "CORS_ORIGIN_REJECTED") {
		t.Fatalf("denied CORS response = (%d, %s), want 403 CORS_ORIGIN_REJECTED", deniedResponse.Code, deniedResponse.Body.String())
	}
	if nextCalled {
		t.Fatal("principal handler ran for a disallowed origin")
	}

	preflight := httptest.NewRequest(http.MethodOptions, "http://auth.test/v1/spaces/spc_test/installations/ins_test/approvals", nil)
	preflight.Header.Set("Origin", "https://app.test")
	preflight.Header.Set("Access-Control-Request-Method", "PUT")
	preflight.Header.Set("Access-Control-Request-Headers", "authorization, if-match")
	preflightResponse := httptest.NewRecorder()
	handler.ServeHTTP(preflightResponse, preflight)
	if preflightResponse.Code != http.StatusNoContent || preflightResponse.Header().Get("Access-Control-Allow-Origin") != "https://app.test" || preflightResponse.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("allowed preflight = (%d, %v), want explicit CORS headers", preflightResponse.Code, preflightResponse.Header())
	}
	if !strings.Contains(preflightResponse.Header().Get("Access-Control-Allow-Methods"), "PUT") ||
		!strings.Contains(preflightResponse.Header().Get("Access-Control-Allow-Headers"), "If-Match") || nextCalled {
		t.Fatal("approved origins cannot preflight conditional installation approval")
	}
	if !strings.Contains(preflightResponse.Header().Get("Access-Control-Expose-Headers"), "Retry-After") {
		t.Fatal("approved origins cannot read Retry-After")
	}

	allowed := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
	allowed.Header.Set("Origin", "https://app.test")
	allowedResponse := httptest.NewRecorder()
	handler.ServeHTTP(allowedResponse, allowed)
	if allowedResponse.Code != http.StatusNoContent || allowedResponse.Header().Get("Access-Control-Allow-Origin") != "https://app.test" {
		t.Fatalf("allowed CORS response = (%d, %v), want explicit origin", allowedResponse.Code, allowedResponse.Header())
	}
}

func TestDirectSAMLFormNavigationDoesNotGrantCORSOrReplay(t *testing.T) {
	const callback = "/v1/sso/sso_fixture/callback"
	const form = "application/x-www-form-urlencoded; charset=utf-8"
	for _, test := range []struct {
		name, method, path, mediaType string
		idempotency                   bool
		status                        int
		code                          string
	}{
		{name: "form", method: http.MethodPost, path: callback, mediaType: form, status: http.StatusNoContent},
		{name: "multipart", method: http.MethodPost, path: callback, mediaType: "multipart/form-data; boundary=fixture", status: http.StatusNoContent},
		{name: "form replay key", method: http.MethodPost, path: callback, mediaType: form, idempotency: true, status: http.StatusBadRequest, code: "VALIDATION_FAILED"},
		{name: "json", method: http.MethodPost, path: callback, mediaType: "application/json", status: http.StatusForbidden, code: "CORS_ORIGIN_REJECTED"},
		{name: "another route", method: http.MethodPost, path: callback + "/other", mediaType: form, status: http.StatusForbidden, code: "CORS_ORIGIN_REJECTED"},
		{name: "preflight", method: http.MethodOptions, path: callback, mediaType: form, status: http.StatusForbidden, code: "CORS_ORIGIN_REJECTED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, "https://auth.test"+test.path, nil)
			req.Header.Set("Origin", "https://idp.test")
			req.Header.Set("Content-Type", test.mediaType)
			if test.idempotency {
				req.Header.Set("Idempotency-Key", "saml-navigation")
			}
			res := httptest.NewRecorder()
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			Middleware(Principal, next).ServeHTTP(res, req)
			if res.Code != test.status || !strings.Contains(res.Body.String(), test.code) ||
				res.Header().Get("Access-Control-Allow-Origin") != "" || res.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected response status or security headers: HTTP %d", res.Code)
			}
		})
	}
}

func TestMiddlewarePreservesValidRequestIDAndReplacesOversizedID(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	valid := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
	valid.Header.Set("X-Request-Id", "req_client_123")
	validResponse := httptest.NewRecorder()
	Middleware(Principal, next).ServeHTTP(validResponse, valid)
	if got := validResponse.Header().Get("X-Request-Id"); got != "req_client_123" {
		t.Fatalf("valid request ID = %q, want caller value", got)
	}

	oversized := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
	oversized.Header.Set("X-Request-Id", strings.Repeat("x", 129))
	oversizedResponse := httptest.NewRecorder()
	Middleware(Principal, next).ServeHTTP(oversizedResponse, oversized)
	if got := oversizedResponse.Header().Get("X-Request-Id"); got == "" || len(got) > 128 || got == strings.Repeat("x", 129) {
		t.Fatalf("oversized request ID = %q, want a generated bounded ID", got)
	}
}

func TestPlaneRateLimitsAreIndependentAndExhaustionIsIsolated(t *testing.T) {
	counts := make(map[string]int)
	rateLimit := func(_ context.Context, key string, limit int, _ time.Duration) (bool, time.Duration, error) {
		counts[key]++
		if limit == 0 {
			t.Fatal("plane rate limit was not configured")
		}
		return counts[key] <= 1, 1900 * time.Millisecond, nil
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	request := func(handler http.Handler) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}

	principal := MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(Principal, next, nil, nil, nil, nil, rateLimit)
	server := MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(Server, next, nil, nil, nil, nil, rateLimit)
	if got := request(principal).Code; got != http.StatusNoContent {
		t.Fatalf("first principal request = %d, want %d", got, http.StatusNoContent)
	}
	if got := request(principal); got.Code != http.StatusTooManyRequests || got.Header().Get("Retry-After") != "2" {
		t.Fatalf("exhausted principal request status=%d, retry=%q", got.Code, got.Header().Get("Retry-After"))
	}
	if got := request(server).Code; got != http.StatusNoContent {
		t.Fatalf("server request after principal exhaustion = %d, want %d", got, http.StatusNoContent)
	}
	if len(counts) != 2 {
		t.Fatalf("rate-limit keys = %d, want one independent key per plane", len(counts))
	}
	for key := range counts {
		if strings.Contains(key, "192.0.2.1") || strings.Contains(key, "principal") || strings.Contains(key, "server") {
			t.Fatalf("rate-limit key %q leaks raw transport identity or plane", key)
		}
	}
}

func TestPrincipalProxyClientAddress(t *testing.T) {
	const proxy = "192.0.2.8"
	trusted := []netip.Prefix{netip.MustParsePrefix(proxy + "/32"), netip.MustParsePrefix("2001:db8::1/128")}
	for _, tc := range []struct {
		name, peer, want string
		plane            Plane
		forwarded        []string
		withoutTrust     bool
	}{
		{"trusted chain", proxy, "198.51.100.22", Principal, []string{"203.0.113.33, 198.51.100.22", "2001:db8::1"}, false},
		{"another client", proxy, "198.51.100.23", Principal, []string{"198.51.100.23"}, false},
		{"untrusted peer", "198.51.100.22", "198.51.100.22", Principal, []string{"203.0.113.33"}, false},
		{"trust disabled", proxy, proxy, Principal, []string{"198.51.100.22"}, true},
		{"server plane", proxy, proxy, Server, []string{"198.51.100.22"}, false},
		{"operations plane", proxy, proxy, Ops, []string{"198.51.100.22"}, false},
		{"malformed nearest hop", proxy, proxy, Principal, []string{"198.51.100.22, invalid"}, false},
		{"trusted hops only", proxy, proxy, Principal, []string{"2001:db8::1"}, false},
		{"mapped addresses", "::ffff:" + proxy, "198.51.100.22", Principal, []string{"::ffff:198.51.100.22"}, false},
		{"mapped unspecified", proxy, proxy, Principal, []string{"::ffff:0.0.0.0"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://auth.example.test/v1/me", nil)
			req.RemoteAddr = net.JoinHostPort(tc.peer, "5678")
			req.Header["X-Forwarded-For"] = tc.forwarded
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !requestinfo.Get(r.Context()).IP.Equal(net.ParseIP(tc.peer)) {
					t.Error("credential policy receives a different socket peer")
				}
				if got := requestinfo.ClientIP(r.Context()).String(); got != tc.want {
					t.Errorf("authentication client IP = %q, want %q", got, tc.want)
				}
				w.WriteHeader(http.StatusNoContent)
			})
			called := false
			limiter := func(_ context.Context, key string, _ int, _ time.Duration) (bool, time.Duration, error) {
				called = true
				if key != transportRateLimitKey(tc.plane, net.ParseIP(tc.want)) {
					t.Error("transport limit used the wrong client address")
				}
				return true, 0, nil
			}
			proxies := trusted
			if tc.withoutTrust {
				proxies = nil
			}
			handler := MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(tc.plane, next, nil, nil, nil, nil, limiter, proxies...)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if !called || response.Code != http.StatusNoContent {
				t.Fatalf("request did not traverse the limiter and handler (HTTP %d)", response.Code)
			}
		})
	}
}

func TestUserOnlyRouteMayOmitMemberPermission(t *testing.T) {
	if !userOnly([]Subject{User}) {
		t.Fatal("a user-account route should be allowed without a member permission")
	}
	if userOnly([]Subject{User, Human}) || userOnly([]Subject{Human}) || userOnly(nil) {
		t.Fatal("only an exact U-only subject set may omit a member permission")
	}
}

func TestRouteRegistrationRejectsIncompleteSpecs(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
	}{
		{name: "name", spec: NewSpec("", http.MethodGet, "/test", Principal, "self:read", []Subject{Human})},
		{name: "method", spec: NewSpec("route.test", "", "/test", Principal, "self:read", []Subject{Human})},
		{name: "path", spec: NewSpec("route.test", http.MethodGet, "", Principal, "self:read", []Subject{Human})},
		{name: "plane", spec: NewSpec("route.test", http.MethodGet, "/test", "", "self:read", []Subject{Human})},
		{name: "subjects", spec: NewSpec("route.test", http.MethodGet, "/test", Principal, "self:read", nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertRoutePanic(t, func() {
				Register[struct{}, struct{}](nil, tc.spec, nil)
			})
		})
	}

	assertRoutePanic(t, func() {
		RegisterNonJSON(http.NewServeMux(), NewSpec("", "", "", "", "", nil, WithNonJSON()), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	})
}

func TestNewSpecExposesCompleteDeclarationSnapshot(t *testing.T) {
	spec := NewSpec("route.complete", http.MethodPost, "/complete", Server, "auth.test:write", []Subject{HumanAgent}, WithStepUp(), WithAuthoritativeCheck(), WithMaxBodyBytes(1234))
	declaration, ok := getDeclaration(spec)
	if !ok || declaration.Name != "route.complete" || declaration.Method != http.MethodPost || declaration.Path != "/complete" || declaration.Plane != Server || declaration.Permission != "auth.test:write" || len(declaration.Subjects) != 1 || !declaration.StepUp || !declaration.AuthoritativeCheck || declaration.MaxBodyBytes != 1234 {
		t.Fatalf("declaration = %+v, want complete constructor snapshot", declaration)
	}
}

func TestMuxRejectsHandlersOutsideRouteRegistry(t *testing.T) {
	mux := NewMux()
	mux.Handle("GET /unregistered", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if err := Validate(mux); err == nil || !strings.Contains(err.Error(), "GET /unregistered") {
		t.Fatalf("Validate error = %v, want unregistered handler failure", err)
	}
}

func TestMuxAcceptsDeclaredJSONAndNonJSONHandlers(t *testing.T) {
	start := len(Specs())
	mux := NewMux()
	api := humago.New(mux, HumaConfig("route mux test", "1.0.0"))
	Register(api, NewSpec("route.mux.json", http.MethodGet, "/mux-json", Principal, "self:read", []Subject{Human}), func(context.Context, *struct{}) (*struct{}, error) { return &struct{}{}, nil })
	RegisterNonJSON(mux, NewSpec("route.mux.protocol", http.MethodGet, "/mux-protocol", Principal, "", []Subject{Public}, WithNonJSON()), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if err := Validate(mux); err != nil {
		t.Fatalf("Validate returned error for declared handlers: %v", err)
	}
	if err := ValidatePlane(mux, Principal, Specs()[start:]); err != nil {
		t.Fatalf("ValidatePlane returned error for declared handlers: %v", err)
	}
}

func TestValidatePlaneRequiresMatchingDeclarationsAndHandlers(t *testing.T) {
	spec := Declaration{Name: "me", Method: "GET", Path: "/me", Plane: Principal, Subjects: []Subject{User}}
	otherPath, otherName, otherPlane, incomplete := spec, spec, spec, spec
	otherPath.Path = "/another"
	otherName.Name = "another"
	otherPlane.Plane = Ops
	incomplete.Subjects = nil
	for _, tc := range []struct {
		name     string
		handlers []string
		specs    []Declaration
		want     string
	}{
		{"empty", nil, nil, "no route.Spec"},
		{"incomplete", []string{"GET /me"}, []Declaration{incomplete}, "incomplete"},
		{"duplicate operation", []string{"GET /me", "GET /another"}, []Declaration{spec, otherPath}, "duplicate operation"},
		{"duplicate pattern", []string{"GET /me"}, []Declaration{spec, otherName}, "duplicate handler"},
		{"missing handler", nil, []Declaration{spec}, "has no handler"},
		{"other listener", []string{"GET /me", "GET /another"}, []Declaration{otherPlane, otherPath}, "has no route.Spec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := NewMux()
			for _, pattern := range tc.handlers {
				mux.Handle(pattern, http.NotFoundHandler())
			}
			if err := ValidatePlane(mux, Principal, tc.specs); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidatePlane returned %v, want %q", err, tc.want)
			}
		})
	}
}

func assertRoutePanic(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("route registration did not reject an incomplete spec")
		}
	}()
	fn()
}

func TestRegisterMapsInternalErrorsToUnavailable(t *testing.T) {
	mux := http.NewServeMux()
	api := humago.New(mux, HumaConfig("route test", "1.0.0"))
	Register(api, NewSpec("route.internal-error", http.MethodGet, "/internal-error", Principal, "self:read", []Subject{Human}), func(context.Context, *struct{}) (*struct{}, error) {
		return nil, errors.New("database connection details must not escape")
	})

	req := httptest.NewRequest(http.MethodGet, "/internal-error", nil)
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, req)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusServiceUnavailable)
	}
	body := res.Body.String()
	if !strings.Contains(body, `"code":"UNAVAILABLE"`) || strings.Contains(body, "database connection details") {
		t.Fatalf("response = %s, want sanitized UNAVAILABLE error", body)
	}
}

type fakeIdempotencyManager struct {
	mu           sync.Mutex
	hash         []byte
	completed    *idempotency.Response
	reservations int
	begins       int
}

type fakeIdempotencyTx struct {
	manager *fakeIdempotencyManager
	closed  bool
}

func (m *fakeIdempotencyManager) BeginIdempotency(context.Context) (idempotency.Transaction, error) {
	m.mu.Lock()
	m.begins++
	m.mu.Unlock()
	return &fakeIdempotencyTx{manager: m}, nil
}

func (t *fakeIdempotencyTx) Context(ctx context.Context) context.Context { return ctx }

func (t *fakeIdempotencyTx) Reserve(_ context.Context, in idempotency.Request) (idempotency.Reservation, error) {
	t.manager.mu.Lock()
	defer t.manager.mu.Unlock()
	if t.manager.hash == nil {
		t.manager.hash = append([]byte(nil), in.RequestHash...)
		t.manager.reservations++
		return idempotency.Reservation{ID: "idk_test"}, nil
	}
	if !bytes.Equal(t.manager.hash, in.RequestHash) {
		return idempotency.Reservation{Conflict: true}, nil
	}
	if t.manager.completed != nil {
		return idempotency.Reservation{Replay: true, StatusCode: t.manager.completed.StatusCode, Headers: t.manager.completed.Headers, Body: t.manager.completed.Body}, nil
	}
	return idempotency.Reservation{InProgress: true}, nil
}

func (t *fakeIdempotencyTx) Complete(_ context.Context, _ string, response idempotency.Response) error {
	t.manager.mu.Lock()
	defer t.manager.mu.Unlock()
	copyResponse := response
	copyResponse.Body = append([]byte(nil), response.Body...)
	t.manager.completed = &copyResponse
	return nil
}

func (t *fakeIdempotencyTx) Commit(context.Context) error   { t.closed = true; return nil }
func (t *fakeIdempotencyTx) Rollback(context.Context) error { t.closed = true; return nil }

func TestIdempotencyValidatesCredentialBeforeReplayAndReusesCommittedResponse(t *testing.T) {
	manager := &fakeIdempotencyManager{}
	calls := 0
	validate := func(_ context.Context, _ string, raw string) error {
		if raw != "Bearer valid" {
			return apierr.New("UNAUTHENTICATED", "credential is inactive")
		}
		return nil
	}
	handler := MiddlewareWithIdempotency(Principal, managerHandler(&calls), manager, validate)
	request := func(body, authorization string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://auth.test/v1/members", strings.NewReader(body))
		req.Header.Set("Idempotency-Key", "member-create-1")
		req.Header.Set("Authorization", authorization)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	first := request(`{"name":"one"}`, "Bearer valid")
	if first.Code != http.StatusCreated || calls != 1 {
		t.Fatalf("first response = (%d, calls=%d), want created and one call", first.Code, calls)
	}
	replay := request(`{"name":"one"}`, "Bearer valid")
	if replay.Code != http.StatusCreated || replay.Header().Get("Idempotency-Replayed") != "true" || calls != 1 {
		t.Fatalf("replay = (%d, replay=%q, calls=%d)", replay.Code, replay.Header().Get("Idempotency-Replayed"), calls)
	}
	invalid := request(`{"name":"one"}`, "Bearer revoked")
	if invalid.Code != http.StatusUnauthorized || !strings.Contains(invalid.Body.String(), "UNAUTHENTICATED") || calls != 1 {
		t.Fatalf("invalid credential replay = (%d, %s, calls=%d)", invalid.Code, invalid.Body.String(), calls)
	}
	conflict := request(`{"name":"two"}`, "Bearer valid")
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "IDEMPOTENCY_KEY_REUSED") || calls != 1 {
		t.Fatalf("changed request = (%d, %s, calls=%d)", conflict.Code, conflict.Body.String(), calls)
	}
}

func TestIdempotencyBindsInstallationApprovalToIfMatch(t *testing.T) {
	calls := 0
	handler := MiddlewareWithIdempotency(Principal, managerHandler(&calls), &fakeIdempotencyManager{}, nil)
	request := func(matches ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/v1/spaces/spc_test/installations/ins_test/approvals", nil)
		req.Header.Set("Idempotency-Key", "installation-approval")
		for _, match := range matches {
			req.Header.Add("If-Match", match)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	if got := request(`"first"`); got.Code != http.StatusCreated || calls != 1 {
		t.Fatalf("first approval status=%d calls=%d", got.Code, calls)
	}
	if got := request(`"first"`); got.Header().Get("Idempotency-Replayed") != "true" || calls != 1 {
		t.Fatal("identical conditional approval was not replayed")
	}
	for _, matches := range [][]string{nil, {""}, {`"next"`}, {`"first"`, `"next"`}} {
		got := request(matches...)
		if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), "IDEMPOTENCY_KEY_REUSED") || calls != 1 {
			t.Fatalf("changing the approval condition replayed a different request: status=%d calls=%d", got.Code, calls)
		}
	}
}

func TestPrincipalCredentialIssuanceBypassesReplayStore(t *testing.T) {
	base := "/v1/applications/app_test/api-keys"
	directories := "/v1/spaces/spc_test/directories"
	for _, tc := range []struct {
		method string
		path   string
		body   string
		secret bool
	}{
		{http.MethodPost, base, "{}", true},
		{http.MethodPost, base + "/key_test/rotate", "", true},
		{http.MethodPost, base + "/key_test/revoke", "", false},
		{http.MethodPut, base + "/key_test/grants", `{"grants":[]}`, false},
		{http.MethodPost, "/v1/me/agents", "{}", true},
		{http.MethodPost, "/v1/me/agents/mem_test/rotate", "", true},
		{http.MethodPost, "/v1/me/agents/mem_test/stop", "", false},
		{http.MethodPost, "/v1/me/factors", `{"kind":"totp"}`, true},
		{http.MethodPost, "/v1/me/factors", `{"kind":"backup_code"}`, true},
		{http.MethodPost, "/v1/me/factors", `{"kind":"passkey"}`, false},
		{http.MethodPost, "/v1/me/factors/totp/setup", "{}", true},
		{http.MethodPost, "/v1/me/factors/totp/confirm", "{}", false},
		{http.MethodPost, directories, `{"name":"Directory"}`, true},
		{http.MethodPatch, directories + "/dir_test", `{"rotate_token":true}`, true},
		{http.MethodPatch, directories + "/dir_test", `{"name":"Updated","rotate_token":false}`, false},
		{http.MethodPost, directories + "/dir_test/groups/g_test/grants", "{}", false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			manager := &fakeIdempotencyManager{}
			calls := 0
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := readRequestBody(r)
				if err != nil || string(body) != tc.body {
					t.Fatal("idempotency check changed the request")
				}
				managerHandler(&calls).ServeHTTP(w, r)
			})
			handler := MiddlewareWithIdempotency(Principal, next, manager, nil)
			for i := 0; i < 2; i++ {
				request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				request.Header.Set("Idempotency-Key", "credential-key")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if tc.secret {
					if response.Code != http.StatusBadRequest || calls != 0 || manager.begins != 0 {
						t.Fatal("credential issuance reached the handler or replay store")
					}
				} else if response.Code != http.StatusCreated || calls != 1 || manager.begins != i+1 {
					t.Fatal("non-secret mutation lost replay support")
				}
			}
		})
	}
}

func TestServerDecisionsRejectIdempotencyKeys(t *testing.T) {
	for _, path := range []string{
		"/server/v1/authz/check", "/server/v1/authz/batch-check", "/server/v1/authz/explain", "/server/v1/authz/simulate", "/server/v1/tokens/introspect",
	} {
		t.Run(path, func(t *testing.T) {
			manager := &fakeIdempotencyManager{
				hash:      []byte("historical request"),
				completed: &idempotency.Response{StatusCode: http.StatusOK, Body: []byte(`{"data":{"decision":"allow"}}`)},
			}
			calls := 0
			handler := MiddlewareWithIdempotency(Server, managerHandler(&calls), manager, nil)
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
			request.Header.Set("Authorization", "Bearer valid")
			request.Header.Set("Idempotency-Key", "same-decision")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"VALIDATION_FAILED"`) || calls != 0 || manager.begins != 0 {
				t.Fatalf("decision with replay key = %d (calls=%d, replay transactions=%d)", response.Code, calls, manager.begins)
			}
			request.Header.Set("Idempotency-Key", "")
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || calls != 0 || manager.begins != 0 {
				t.Fatal("empty replay key reached a decision or its replay store")
			}
			request.Header.Del("Idempotency-Key")
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusCreated || calls != 1 || manager.begins != 0 {
				t.Fatal("decision without a replay key did not reach its handler")
			}
		})
	}
}

func TestServerDecisionsBoundStorageBeforeAuthentication(t *testing.T) {
	for _, path := range []string{
		"/server/v1/authz/check", "/server/v1/authz/batch-check", "/server/v1/authz/explain", "/server/v1/authz/simulate", "/server/v1/tokens/introspect",
	} {
		t.Run(path, func(t *testing.T) {
			called := false
			limit := func(ctx context.Context, _ string, _ int, _ time.Duration) (bool, time.Duration, error) {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 10*time.Second {
					t.Error("decision rate limit did not receive a bounded context")
				}
				return false, 0, context.DeadlineExceeded
			}
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
			handler := MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(Server, next, nil, nil, nil, nil, limit)
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
			request.Header.Set("Authorization", "Bearer server-test")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if called || response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"UNAVAILABLE"`) {
				t.Fatal("decision did not fail closed when rate-limit storage failed")
			}
		})
	}
}

func TestServerDecisionsHonorCallerDeadline(t *testing.T) {
	for _, path := range []string{
		"/server/v1/authz/check", "/server/v1/authz/batch-check", "/server/v1/authz/explain", "/server/v1/authz/simulate", "/server/v1/tokens/introspect",
	} {
		t.Run(path, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			callerDeadline, _ := ctx.Deadline()
			check := func(ctx context.Context) {
				t.Helper()
				deadline, ok := ctx.Deadline()
				if !ok || deadline.After(callerDeadline) {
					t.Fatal("decision extended the caller deadline")
				}
			}
			validated := false
			validate := func(ctx context.Context, _, _ string) error {
				check(ctx)
				validated = true
				return nil
			}
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				check(r.Context())
				w.WriteHeader(http.StatusNoContent)
			})
			request := httptest.NewRequest(http.MethodPost, path, nil).WithContext(ctx)
			request.Header.Set("Authorization", "Bearer server-test")
			response := httptest.NewRecorder()
			MiddlewareWithIdempotency(Server, next, nil, validate).ServeHTTP(response, request)
			if !validated || response.Code != http.StatusNoContent {
				t.Fatal("decision did not preserve the caller deadline through authentication and handling")
			}
		})
	}
}

func TestCredentialValidationRunsBeforeEveryRoute(t *testing.T) {
	called := 0
	validated := 0
	validate := func(_ context.Context, plane, raw string) error {
		validated++
		if plane != string(Principal) || raw != "Bearer valid" {
			return apierr.New("CREDENTIAL_PLANE_MISMATCH", "credential is not accepted on this plane")
		}
		return nil
	}
	handler := MiddlewareWithIdempotency(Principal, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }), nil, validate)
	invalid := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
	invalid.Header.Set("Authorization", "Bearer wrong")
	invalidResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusUnauthorized || called != 0 || validated != 1 {
		t.Fatalf("invalid credential = (%d, called=%d, validated=%d), want pre-route rejection", invalidResponse.Code, called, validated)
	}
	valid := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
	valid.Header.Set("Authorization", "Bearer valid")
	handler.ServeHTTP(httptest.NewRecorder(), valid)
	if called != 1 || validated != 2 {
		t.Fatalf("valid credential did not reach route: called=%d validated=%d", called, validated)
	}
}

func TestSCIMSearchUsesDirectoryCredentialAndNeverReplaysReadResults(t *testing.T) {
	for _, collection := range []string{"Users", "Groups"} {
		t.Run(collection, func(t *testing.T) {
			manager := &fakeIdempotencyManager{}
			calls := 0
			validate := func(ctx context.Context, plane, raw string) error {
				if plane != string(Principal) || SCIMDirectoryID(ctx) != "dir_test" || raw != "Bearer current" {
					return apierr.New("UNAUTHENTICATED", "directory credential is invalid")
				}
				return nil
			}
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if SCIMDirectoryID(r.Context()) != "dir_test" {
					t.Fatal("handler did not receive directory scope")
				}
				calls++
				w.WriteHeader(http.StatusNoContent)
			})
			handler := MiddlewareWithIdempotency(Principal, next, manager, validate)
			request := func(path, token string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
				r.Header.Set("Authorization", "Bearer "+token)
				r.Header.Set("Idempotency-Key", "same-search")
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			path := "/scim/v2/dir_test/" + collection + "/.search"
			for range 2 {
				res := request(path, "current")
				if res.Code != http.StatusNoContent || res.Header().Get("Idempotency-Replayed") != "" {
					t.Fatal("current directory search was rejected or replayed")
				}
			}
			if calls != 2 || manager.reservations != 0 {
				t.Fatal("search results entered the write replay store")
			}
			for _, tc := range []struct{ path, token string }{
				{path, "revoked"},
				{"/scim/v2/dir_other/" + collection + "/.search", "current"},
				{"/scim/v2/dir_test/" + collection + "/not-search", "current"},
				{"/v1/me", "current"},
			} {
				if res := request(tc.path, tc.token); res.Code != http.StatusUnauthorized || calls != 2 {
					t.Fatal("search credential escaped its directory and route scope")
				}
			}
		})
	}
}

func TestSCIMReadBoundsDatabaseFailureBeforeAuthentication(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/scim/v2/dir_test/Users"},
		{http.MethodGet, "/scim/v2/dir_test/Groups/dgrp_test"},
		{http.MethodPost, "/scim/v2/dir_test/Users/.search"},
		{http.MethodPost, "/scim/v2/dir_test/Groups/.search"},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			called := false
			limit := func(ctx context.Context, _ string, _ int, _ time.Duration) (bool, time.Duration, error) {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 10*time.Second {
					t.Error("SCIM rate limit did not receive a bounded context")
				}
				return false, 0, context.DeadlineExceeded
			}
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
			handler := MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(Principal, next, nil, nil, nil, nil, limit)
			request := httptest.NewRequest(tc.method, tc.path, nil)
			request.Header.Set("Authorization", "Bearer directory-test")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if called || response.Code != http.StatusServiceUnavailable || response.Header().Get("Content-Type") != "application/scim+json" ||
				!strings.Contains(response.Body.String(), `"status":"503"`) {
				t.Fatal("SCIM read did not fail closed with a SCIM error when rate-limit storage failed")
			}
		})
	}
}

func TestSCIMReadDeadlineHonorsCallerAndReachesHandler(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	callerDeadline, _ := ctx.Deadline()
	check := func(ctx context.Context) {
		t.Helper()
		deadline, ok := ctx.Deadline()
		if !ok || deadline.After(callerDeadline) {
			t.Fatal("SCIM read extended the caller deadline")
		}
	}
	validate := func(ctx context.Context, _, _ string) error {
		check(ctx)
		if SCIMDirectoryID(ctx) != "dir_test" {
			t.Fatal("SCIM read did not pass directory scope to authentication")
		}
		return nil
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/scim/v2/dir_test/Users", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	MiddlewareWithIdempotency(Principal, next, nil, validate).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("bounded SCIM read returned %d", response.Code)
	}
}

func TestSCIMTransportRateLimitUsesSCIMError(t *testing.T) {
	limit := func(context.Context, string, int, time.Duration) (bool, time.Duration, error) {
		return false, 22 * time.Second, nil
	}
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("rate-limited request reached its handler") })
	handler := MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(Principal, next, nil, nil, nil, nil, limit)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request := httptest.NewRequest(method, "/scim/v2/dir_test/Users", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusTooManyRequests || response.Header().Get("Content-Type") != "application/scim+json" ||
			response.Header().Get("Retry-After") != "22" ||
			!strings.Contains(response.Body.String(), `"status":"429"`) {
			t.Fatal("SCIM rate limiting did not return a SCIM error")
		}
	}
}

func TestProtocolCredentialsAreRoutedOnlyToTheirOwnEndpoint(t *testing.T) {
	for _, tc := range []struct {
		plane          Plane
		method, path   string
		basic, handled bool
	}{
		{Principal, "GET", "/oauth/userinfo", false, true},
		{Principal, "POST", "/oauth/token", true, true},
		{Principal, "POST", OIDCWorkspaceBootstrapPath, true, true},
		{Principal, "GET", OIDCWorkspaceBootstrapPath, true, false},
		{Principal, "POST", OIDCWorkspaceBootstrapPath, false, false},
		{Server, "POST", OIDCWorkspaceBootstrapPath, true, false},
		{Principal, "POST", "/oauth/userinfo", false, false},
		{Principal, "GET", "/oauth/userinfo/", false, false},
		{Principal, "POST", "/oauth/token", false, false},
		{Principal, "GET", "/oauth/userinfo", true, false},
		{Principal, "GET", "/v1/me", false, false},
		{Principal, "POST", "/oauth/authorize", true, false},
		{Server, "GET", "/oauth/userinfo", false, false},
		{Ops, "POST", "/oauth/token", true, false},
	} {
		t.Run(string(tc.plane)+tc.method+tc.path, func(t *testing.T) {
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			validate := func(context.Context, string, string) error {
				return apierr.New("UNAUTHENTICATED", "a session is required")
			}
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.basic {
				r.SetBasicAuth("test-client", "test-secret")
			} else {
				r.Header.Set("Authorization", "Bearer oui_test")
			}
			w := httptest.NewRecorder()
			MiddlewareWithIdempotency(tc.plane, next, nil, validate).ServeHTTP(w, r)
			want := http.StatusUnauthorized
			if tc.handled {
				want = http.StatusNoContent
			}
			if w.Code != want {
				t.Fatalf("status=%d, want %d", w.Code, want)
			}
		})
	}
}

func TestWorkspaceBootstrapRejectsTransportIdempotency(t *testing.T) {
	manager := &fakeIdempotencyManager{}
	calls := 0
	handler := MiddlewareWithIdempotency(Principal, managerHandler(&calls), manager, nil)
	request := httptest.NewRequest(http.MethodPost, OIDCWorkspaceBootstrapPath, nil)
	request.SetBasicAuth("test-client", "test-secret")
	request.Header.Set("Idempotency-Key", "bootstrap")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || calls != 0 || !strings.Contains(response.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("workspace bootstrap with a transport idempotency key returned %d and invoked the handler %d times", response.Code, calls)
	}
}

func TestCredentialMismatchIsAuditedWithoutSecret(t *testing.T) {
	var gotPlane Plane
	var gotType, gotCode string
	called := false
	validate := func(context.Context, string, string) error {
		return apierr.New("CREDENTIAL_PLANE_MISMATCH", "wrong plane")
	}
	auditFailure := func(_ context.Context, plane Plane, credentialType, code string) error {
		gotPlane, gotType, gotCode = plane, credentialType, code
		return nil
	}
	handler := MiddlewareWithCredentialAudit(Principal, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }), validate, auditFailure)
	request := httptest.NewRequest(http.MethodGet, "http://auth.test/v1/me", nil)
	request.Header.Set("Authorization", "Bearer ply_sk_public-prefix.secret-value")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || called {
		t.Fatalf("response = %d, called=%v, want audited rejection", response.Code, called)
	}
	if gotPlane != Principal || gotType != "application_api_key" || gotCode != "CREDENTIAL_PLANE_MISMATCH" {
		t.Fatalf("audit = (%s, %s, %s), want principal/application_api_key/CREDENTIAL_PLANE_MISMATCH", gotPlane, gotType, gotCode)
	}
}

func TestIdempotencyRejectsInvalidKeyAndOversizedBody(t *testing.T) {
	manager := &fakeIdempotencyManager{}
	calls := 0
	handler := MiddlewareWithIdempotency(Principal, managerHandler(&calls), manager, nil)
	invalid := httptest.NewRequest(http.MethodPost, "http://auth.test/v1/members", strings.NewReader(`{}`))
	invalid.Header.Set("Idempotency-Key", "bad\nkey")
	invalidResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest || !strings.Contains(invalidResponse.Body.String(), "IDEMPOTENCY_KEY_INVALID") {
		t.Fatalf("invalid key response = (%d, %s)", invalidResponse.Code, invalidResponse.Body.String())
	}
	oversized := httptest.NewRequest(http.MethodPost, "http://auth.test/v1/members", strings.NewReader(strings.Repeat("x", maxIdempotencyBody+1)))
	oversized.Header.Set("Idempotency-Key", "large-body")
	oversizedResponse := httptest.NewRecorder()
	handler.ServeHTTP(oversizedResponse, oversized)
	if oversizedResponse.Code != http.StatusRequestEntityTooLarge || !strings.Contains(oversizedResponse.Body.String(), "REQUEST_BODY_TOO_LARGE") {
		t.Fatalf("oversized body response = (%d, %s)", oversizedResponse.Code, oversizedResponse.Body.String())
	}
	if calls != 0 || manager.reservations != 0 {
		t.Fatalf("handler/reservation ran for invalid idempotency input: calls=%d reservations=%d", calls, manager.reservations)
	}
}

func managerHandler(calls *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"created":true}`))
	})
}
