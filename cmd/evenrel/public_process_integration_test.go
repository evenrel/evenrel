package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/testdb"
	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/pquerna/otp/totp"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
)

type publicProcessResponse struct {
	body       []byte
	decisionID string
	replayed   bool
	etag       string
	location   string
	nextCursor string
}

func publicProcessData[T any](t *testing.T, response publicProcessResponse) T {
	t.Helper()
	var envelope struct {
		Data T `json:"data"`
	}
	if err := json.Unmarshal(response.body, &envelope); err != nil {
		t.Fatal("invalid Auth response")
	}
	return envelope.Data
}

func publicProcessDatabaseURLs(t *testing.T, database testdb.Database) (appURL, ownerURL string) {
	t.Helper()
	ctx := t.Context()
	// Only the database's network address is read directly. All product data is
	// created and checked through the CLI and the running process's HTTP APIs.
	connection, err := pgx.Connect(ctx, database.AppURL)
	if err != nil {
		t.Fatal("connect to disposable PostgreSQL")
	}
	var host string
	var port int
	if err := connection.QueryRow(ctx, `SELECT host(inet_server_addr()), inet_server_port()`).Scan(&host, &port); err != nil {
		_ = connection.Close(ctx)
		t.Fatal("identify disposable PostgreSQL address")
	}
	if err := connection.Close(ctx); err != nil {
		t.Fatal("close disposable PostgreSQL address probe")
	}
	dbURL := func(raw string) string {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal("invalid disposable PostgreSQL URL")
		}
		u.Host = net.JoinHostPort(host, strconv.Itoa(port))
		return u.String()
	}
	return dbURL(database.AppURL), dbURL(database.OwnerURL)
}

type publicAuthProcess struct {
	principalURL, peerURL         string
	serverURL, peerServerURL      string
	opsURL, peerOpsURL            string
	operatorToken, operatorSecret string
	signInOperator                func() string
	operatorLogin                 func(base, code string, expected int) publicProcessResponse
	request                       func(base, method, path, token, contentType, version string, input any, expected int, extra ...http.Header) publicProcessResponse
	step                          func(base, token, secret, operation string, data any)
	nextTOTP                      func(string) string
	random                        func() string
	client                        *http.Client
	harness                       *testdb.Harness
	database                      testdb.Database
	primary                       testcontainers.Container
	peer                          testcontainers.Container
	binary                        string
	startProcess                  func(string, testdb.Database) testcontainers.Container
	startConfiguredProcess        func(string, testdb.Database, func(*testcontainers.ContainerRequest)) testcontainers.Container
}

// startPublicAuthProcess boots two independent serve processes on one isolated
// database, initializes the operator through the CLI and enables test registration.
func startPublicAuthProcess(t *testing.T, issuer string) *publicAuthProcess {
	t.Helper()
	return startPublicAuthProcessWithPrimary(t, issuer, "")
}

func startPublicAuthProcessWithPrimary(t *testing.T, issuer, primaryBinary string) *publicAuthProcess {
	t.Helper()
	ctx := t.Context()
	harness, err := testdb.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = harness.Close(context.Background()) })
	database, err := harness.Clone(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	random := func() string {
		t.Helper()
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			t.Fatal("generate test credential")
		}
		return base64.RawURLEncoding.EncodeToString(value)
	}
	dataKey := func() string {
		t.Helper()
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			t.Fatal("generate test key")
		}
		return base64.StdEncoding.EncodeToString(value)
	}
	operatorPassword := random()
	dir := t.TempDir()
	binary := filepath.Join(dir, "evenrel")
	build := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", binary, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Auth process: %v\n%s", err, output)
	}
	passwordFile := filepath.Join(dir, "operator-password")
	if err := os.WriteFile(passwordFile, []byte(operatorPassword+"\n"), 0600); err != nil {
		t.Fatal("write temporary operator password")
	}
	wrappingKey := make([]byte, 32)
	if _, err := rand.Read(wrappingKey); err != nil {
		t.Fatal("generate signing-key wrapping key")
	}
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate test signing key")
	}
	encryptedKey, err := security.EncryptSigningKeyPEM(signingKey, wrappingKey)
	if err != nil {
		t.Fatal("encrypt test signing key")
	}
	signingFile := filepath.Join(dir, "issuer.pem")
	if err := os.WriteFile(signingFile, encryptedKey, 0600); err != nil {
		t.Fatal("write encrypted test signing key")
	}
	env := map[string]string{
		"EVENREL_ISSUER": issuer, "EVENREL_HTTP_ADDR": ":8080", "EVENREL_OPS_ADDR": ":8082",
		"EVENREL_SESSION_HMAC_KEYS": random(), "EVENREL_DATA_KEY": dataKey(),
		"EVENREL_SIGNING_KEY_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(wrappingKey),
		"EVENREL_SIGNING_KEY_FILE":           "/run/issuer.pem",
	}
	startConfiguredProcess := func(processBinary string, db testdb.Database, configure func(*testcontainers.ContainerRequest)) testcontainers.Container {
		t.Helper()
		processEnv := maps.Clone(env)
		processEnv["EVENREL_DATABASE_URL"], processEnv["EVENREL_MIGRATION_DATABASE_URL"] = publicProcessDatabaseURLs(t, db)
		request := testcontainers.ContainerRequest{
			Image: "alpine:3.22", ImagePlatform: "linux/" + runtime.GOARCH,
			Cmd: []string{"/usr/local/bin/evenrel", "serve"},
			Files: []testcontainers.ContainerFile{
				{HostFilePath: processBinary, ContainerFilePath: "/usr/local/bin/evenrel", FileMode: 0555},
				{HostFilePath: passwordFile, ContainerFilePath: "/run/operator-password", FileMode: 0400},
				{HostFilePath: signingFile, ContainerFilePath: "/run/issuer.pem", FileMode: 0400},
			},
			Env:          processEnv,
			ExposedPorts: []string{"8080/tcp", "8081/tcp", "8082/tcp", "8090/tcp"},
			HostConfigModifier: func(config *container.HostConfig) {
				config.PortBindings = network.PortMap{
					network.MustParsePort("8080/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
					network.MustParsePort("8081/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
					network.MustParsePort("8082/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
					network.MustParsePort("8090/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
				}
			},
			WaitingFor: wait.ForHTTP("/readyz").WithPort("8090/tcp"),
		}
		if configure != nil {
			configure(&request)
		}
		process, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
			ContainerRequest: request, Started: true,
		})
		if process != nil {
			t.Cleanup(func() { _ = process.Terminate(context.Background()) })
		}
		if err != nil {
			t.Fatal("start disposable Auth process", err)
		}
		return process
	}
	startProcess := func(processBinary string, db testdb.Database) testcontainers.Container {
		t.Helper()
		return startConfiguredProcess(processBinary, db, nil)
	}
	if primaryBinary == "" {
		primaryBinary = binary
	}
	process := startProcess(primaryBinary, database)
	cli := func(command ...string) string {
		t.Helper()
		status, output, err := process.Exec(ctx, command, tcexec.Multiplexed())
		if err != nil || status != 0 {
			t.Fatalf("Auth CLI %s failed with exit %d", command[0], status)
		}
		content, err := io.ReadAll(io.LimitReader(output, 16<<10))
		if err != nil {
			t.Fatal("read Auth CLI result")
		}
		return string(content)
	}
	cli("/usr/local/bin/evenrel", "init")
	bootstrap := cli("sh", "-c", "/usr/local/bin/evenrel operator bootstrap --email operator@example.test --password-stdin < /run/operator-password")
	_, after, found := strings.Cut(bootstrap, "operator TOTP secret (shown once): ")
	if !found {
		t.Fatal("operator bootstrap omitted TOTP enrollment")
	}
	operatorSecret, _, found := strings.Cut(after, "\n")
	if !found || operatorSecret == "" {
		t.Fatal("invalid operator TOTP enrollment")
	}
	peer := startProcess(binary, database)
	peerURL, err := peer.PortEndpoint(ctx, "8080/tcp", "http")
	if err != nil {
		t.Fatal("resolve peer principal listener")
	}
	principalURL, err := process.PortEndpoint(ctx, "8080/tcp", "http")
	if err != nil {
		t.Fatal("resolve principal listener")
	}
	serverURL, err := process.PortEndpoint(ctx, "8081/tcp", "http")
	if err != nil {
		t.Fatal("resolve server listener")
	}
	peerServerURL, err := peer.PortEndpoint(ctx, "8081/tcp", "http")
	if err != nil {
		t.Fatal("resolve peer server listener")
	}
	opsURL, err := process.PortEndpoint(ctx, "8082/tcp", "http")
	if err != nil {
		t.Fatal("resolve operator listener")
	}
	peerOpsURL, err := peer.PortEndpoint(ctx, "8082/tcp", "http")
	if err != nil {
		t.Fatal("resolve peer operator listener")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	request := func(base, method, path, token, contentType, version string, input any, expected int, extra ...http.Header) publicProcessResponse {
		t.Helper()
		var body io.Reader
		if input != nil {
			if form, ok := input.(url.Values); ok {
				body = strings.NewReader(form.Encode())
			} else {
				encoded, err := json.Marshal(input)
				if err != nil {
					t.Fatal("encode Auth request")
				}
				body = bytes.NewReader(encoded)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, body)
		if err != nil {
			t.Fatal("construct Auth request")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if input != nil {
			req.Header.Set("Content-Type", contentType)
		}
		if version != "" {
			req.Header.Set("If-Match", version)
		}
		for _, headers := range extra {
			for name, values := range headers {
				for _, value := range values {
					req.Header.Add(name, value)
				}
			}
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed", method, req.URL.Path)
		}
		defer func() { _ = res.Body.Close() }()
		payload, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if err != nil {
			t.Fatal("read Auth response")
		}
		if res.StatusCode != expected {
			var failure struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			_ = json.Unmarshal(payload, &failure)
			t.Fatalf("%s %s returned HTTP %d (%q), expected %d", method, req.URL.Path, res.StatusCode, failure.Error.Code, expected)
		}
		return publicProcessResponse{
			body: payload, decisionID: res.Header.Get("X-Auth-Decision-Id"), replayed: res.Header.Get("Idempotency-Replayed") != "",
			etag: res.Header.Get("ETag"), location: res.Header.Get("Location"), nextCursor: res.Header.Get("X-Next-Cursor"),
		}
	}
	const jsonType = "application/json"
	lastSteps := make(map[string]int64)
	nextTOTP := func(secret string) string {
		t.Helper()
		for {
			current := time.Now().UTC().Unix() / 30
			if current <= lastSteps[secret] {
				timer := time.NewTimer(time.Until(time.Unix((lastSteps[secret]+1)*30, 0)))
				select {
				case <-ctx.Done():
					timer.Stop()
					t.Fatal("waiting for a fresh TOTP step")
				case <-timer.C:
				}
				continue
			}
			code, err := totp.GenerateCode(secret, time.Unix(current*30, 0))
			if err != nil {
				t.Fatal("generate test TOTP")
			}
			lastSteps[secret] = current
			return code
		}
	}
	step := func(base, token, secret, operation string, data any) {
		t.Helper()
		path := "/v1/auth/step-up"
		if base == opsURL {
			path = "/ops/v1/auth/step-up"
		}
		request(base, http.MethodPost, path, token, jsonType, "", map[string]any{
			"operation": operation, "mfa_code": nextTOTP(secret), "request": data,
		}, http.StatusOK)
	}
	operatorLogin := func(base, code string, expected int) publicProcessResponse {
		t.Helper()
		return request(base, http.MethodPost, "/ops/v1/auth/sign-in", "", jsonType, "", map[string]string{
			"email": "operator@example.test", "password": operatorPassword, "mfa_code": code,
		}, expected)
	}
	signInOperator := func() string {
		t.Helper()
		login := publicProcessData[struct {
			Access    string `json:"access_token"`
			UserID    string `json:"user_id"`
			SessionID string `json:"session_id"`
		}](t, operatorLogin(opsURL, nextTOTP(operatorSecret), http.StatusOK))
		if login.Access == "" || !strings.HasPrefix(login.UserID, "usr_") || !strings.HasPrefix(login.SessionID, "ops_") {
			t.Fatal("operator login omitted access token or verified session identity")
		}
		return login.Access
	}
	operatorToken := signInOperator()
	policy := map[string]any{"registration_mode": "open", "require_email_verification": false, "access_token_ttl": 5 * time.Minute}
	step(opsURL, operatorToken, operatorSecret, "ops.settings.update", policy)
	request(opsURL, http.MethodPatch, "/ops/v1/settings", operatorToken, jsonType, "", policy, http.StatusOK)

	return &publicAuthProcess{
		principalURL: principalURL, peerURL: peerURL, serverURL: serverURL, peerServerURL: peerServerURL, opsURL: opsURL, peerOpsURL: peerOpsURL,
		operatorToken: operatorToken, operatorSecret: operatorSecret, signInOperator: signInOperator, operatorLogin: operatorLogin,
		request: request, step: step, nextTOTP: nextTOTP, random: random,
		client: client, harness: harness, database: database, primary: process, peer: peer, binary: binary,
		startProcess: startProcess, startConfiguredProcess: startConfiguredProcess,
	}
}

type processSpaceAdmin struct {
	token, refresh, userID, spaceID, memberID, password string
	enrollTOTP                                          func() string
}

func (f *publicAuthProcess) registerSpaceAdmin(t *testing.T, email, name, slug string) processSpaceAdmin {
	t.Helper()
	const jsonType = "application/json"
	request, principalURL := f.request, f.principalURL
	adminPassword := f.random()
	registration := publicProcessData[struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Tokens struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		} `json:"tokens"`
	}](t, request(principalURL, http.MethodPost, "/v1/auth/sign-up", "", jsonType, "", map[string]string{
		"email": email, "password": adminPassword,
	}, http.StatusOK))
	if registration.User.ID == "" || registration.Tokens.Access == "" || registration.Tokens.Refresh == "" {
		t.Fatal("administrator registration omitted tokens")
	}
	created := publicProcessData[struct {
		Space struct {
			ID string `json:"id"`
		} `json:"space"`
		Member struct {
			ID string `json:"id"`
		} `json:"member"`
	}](t, request(principalURL, http.MethodPost, "/v1/spaces", registration.Tokens.Access, jsonType, "", map[string]string{
		"name": name, "slug": slug,
	}, http.StatusOK))
	if created.Space.ID == "" || created.Member.ID == "" {
		t.Fatal("Space creation omitted identifiers")
	}
	memberSession := publicProcessData[struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}](t, request(principalURL, http.MethodPost, "/v1/auth/refresh", "", jsonType, "", map[string]string{
		"refresh_token": registration.Tokens.Refresh, "member_id": created.Member.ID,
	}, http.StatusOK))
	admin := memberSession.Access
	if admin == "" || memberSession.Refresh == "" {
		t.Fatal("member selection omitted access token")
	}
	enrollAdminFactor := func() string {
		t.Helper()
		request(principalURL, http.MethodPost, "/v1/auth/step-up", admin, jsonType, "", map[string]any{
			"operation": "me.factors.create", "password": adminPassword, "request": map[string]string{"kind": "totp", "name": "admin"},
		}, http.StatusOK)
		factor := publicProcessData[struct {
			Secret string `json:"secret"`
		}](t, request(principalURL, http.MethodPost, "/v1/me/factors", admin, jsonType, "",
			map[string]string{"kind": "totp", "name": "admin"}, http.StatusOK))
		if factor.Secret == "" {
			t.Fatal("administrator TOTP enrollment omitted secret")
		}
		return factor.Secret
	}

	return processSpaceAdmin{token: admin, refresh: memberSession.Refresh, userID: registration.User.ID, spaceID: created.Space.ID, memberID: created.Member.ID, password: adminPassword, enrollTOTP: enrollAdminFactor}
}
