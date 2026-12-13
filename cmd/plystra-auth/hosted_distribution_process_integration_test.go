//go:build browser && distribution

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plystra/auth/web"
	"github.com/testcontainers/testcontainers-go"
	"golang.org/x/oauth2"
)

func TestHostedDistributionThroughPublicProcess(t *testing.T) {
	if len(web.Index) == 0 {
		t.Fatal("run make web-check before testing the standard embedded binary")
	}
	edge := httptest.NewUnstartedServer(nil)
	t.Cleanup(edge.Close)
	edge.TLS = &tls.Config{Certificates: []tls.Certificate{hostedLoopbackCertificate(t)}, MinVersion: tls.VersionTLS12}
	issuer := "https://" + strings.Replace(edge.Listener.Addr().String(), "127.0.0.1", "localhost", 1)
	f := startPublicAuthProcess(t, issuer)
	goOnly := f.startProcess(buildWithoutHostedAssets(t), f.database)
	image := startHostedImage(t, f)
	var backend atomic.Pointer[httputil.ReverseProxy]
	edge.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backend.Load().ServeHTTP(w, r)
	})
	edge.StartTLS()

	const redirect = "https://rp.example.test/callback"
	publisher := f.registerSpaceAdmin(t, "publisher@example.test", "Publisher", "publisher")
	clientID, _ := registerHostedRelyingParty(t, f, publisher, redirect)
	authorize := func(callback string) string {
		oauth := oauth2.Config{ClientID: clientID, Endpoint: oauth2.Endpoint{AuthURL: issuer + "/oauth/authorize"},
			Scopes: []string{"openid", "email"}, RedirectURL: callback}
		return oauth.AuthCodeURL(f.random(), oauth2.SetAuthURLParam("nonce", f.random()), oauth2.S256ChallengeOption(f.random()))
	}
	edge.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, deployment := range []struct {
		name    string
		process testcontainers.Container
		hosted  bool
	}{{"binary", f.primary, true}, {"container", image, true}, {"go-only", goOnly, false}} {
		t.Run(deployment.name, func(t *testing.T) {
			listener := func(port string) string {
				t.Helper()
				base, err := deployment.process.PortEndpoint(t.Context(), port, "http")
				if err != nil {
					t.Fatal("resolve disposable listener")
				}
				return base
			}
			base, err := url.Parse(listener("8080/tcp"))
			if err != nil {
				t.Fatal("invalid disposable origin")
			}
			backend.Store(httputil.NewSingleHostReverseProxy(base))
			get := func(endpoint, accept, contentType string, status int) (http.Header, string) {
				t.Helper()
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
				if err != nil {
					t.Fatal("construct HTTPS distribution request")
				}
				request.Header.Set("Accept", accept)
				response, err := edge.Client().Do(request)
				if err != nil {
					t.Fatal("distribution request failed")
				}
				defer func() { _ = response.Body.Close() }()
				body, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
				if err != nil || response.StatusCode != status || !strings.HasPrefix(response.Header.Get("Content-Type"), contentType) {
					t.Fatalf("unexpected response at %s: HTTP %d, %s", request.URL.Path, response.StatusCode, response.Header.Get("Content-Type"))
				}
				return response.Header, string(body)
			}

			const jsonType = "application/json"
			_, document := get(issuer+"/.well-known/openid-configuration", jsonType, jsonType, http.StatusOK)
			var metadata struct {
				Issuer string `json:"issuer"`
			}
			if json.Unmarshal([]byte(document), &metadata) != nil || metadata.Issuer != issuer {
				t.Fatal("wrong issuer in discovery")
			}
			_, body := get(authorize(redirect), jsonType, jsonType, http.StatusOK)
			var pending struct {
				RequestID string `json:"request_id"`
			}
			if json.Unmarshal([]byte(body), &pending) != nil || pending.RequestID == "" {
				t.Fatal("missing JSON authorization handle")
			}
			get(authorize("https://outside.example.test/callback"), "text/html", "", http.StatusBadRequest)
			if !deployment.hosted {
				get(issuer+"/oidc/upstream", "text/html", "", http.StatusNotFound)
				get(authorize(redirect), "text/html", jsonType, http.StatusOK)
				return
			}
			headers, html := get(authorize(redirect), "text/html", "text/html", http.StatusOK)
			csp := headers.Get("Content-Security-Policy")
			for _, directive := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "font-src 'self'",
				"connect-src 'self'", "base-uri 'none'", "frame-ancestors 'none'", "form-action https:"} {
				if !strings.Contains(csp, directive) {
					t.Fatalf("missing %s", directive)
				}
			}
			if headers.Get("Cache-Control") != "no-store" || headers.Get("Referrer-Policy") != "no-referrer" ||
				headers.Get("X-Content-Type-Options") != "nosniff" || strings.Contains(csp, "unsafe-") {
				t.Fatal("insufficient hosted page protection")
			}
			match := regexp.MustCompile(`src="(/oidc/assets/[\w.-]+\.js)"`).FindStringSubmatch(html)
			if len(match) != 2 {
				t.Fatal("missing hosted script")
			}
			_, script := get(issuer+match[1], "*/*", "text/javascript", http.StatusOK)
			if !strings.Contains(script, "Sign in with a passkey") {
				t.Fatal("distribution omitted the current hosted application")
			}
			upstream, _ := get(issuer+"/oidc/upstream", "text/html", "text/html", http.StatusOK)
			if !strings.Contains(upstream.Get("Content-Security-Policy"), "form-action 'none'") {
				t.Fatal("upstream callback permits form submission")
			}
			for _, port := range []string{"8081/tcp", "8082/tcp"} {
				f.request(listener(port), http.MethodGet, match[1], "", "", "", nil, http.StatusNotFound)
				f.request(listener(port), http.MethodGet, "/oidc/upstream", "", "", "", nil, http.StatusNotFound)
			}
		})
	}
}

// The overlay hides only generated assets without changing the caller's checkout.
func buildWithoutHostedAssets(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../web/dist/hosted")
	if err != nil {
		t.Fatal(err)
	}
	replace := map[string]string{}
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			replace[path] = ""
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	overlay := filepath.Join(dir, "go-only.json")
	data, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil || os.WriteFile(overlay, data, 0600) != nil {
		t.Fatal("prepare Go-only overlay")
	}
	binary := filepath.Join(dir, "plystra-auth")
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-overlay", overlay, "-o", binary, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Go-only binary: %v\n%s", err, output)
	}
	return binary
}

func startHostedImage(t *testing.T, f *publicAuthProcess) testcontainers.Container {
	t.Helper()
	tag := "local/plystra-auth:hosted-test-" + f.random()
	build := exec.CommandContext(t.Context(), "docker", "build", "--quiet", "--tag", tag, "../..")
	if err := build.Run(); err != nil {
		t.Fatalf("build the repository Dockerfile: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, "docker", "image", "rm", tag).Run(); err != nil {
			t.Errorf("remove disposable distribution image: %v", err)
		}
	})
	return f.startConfiguredProcess(f.binary, f.database, func(r *testcontainers.ContainerRequest) {
		r.Image, r.Cmd = tag, []string{"serve"}
		// Preserve the packaged executable, entrypoint and non-root user.
		// Only the isolated issuer's encrypted test key is needed inside the container.
		for _, file := range r.Files {
			if file.ContainerFilePath == r.Env["PLYSTRA_AUTH_SIGNING_KEY_FILE"] {
				file.FileMode = 0444
				r.Files = []testcontainers.ContainerFile{file}
				return
			}
		}
		t.Fatal("missing encrypted test signing key")
	})
}
