package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/plystra/auth/internal/security"
	"github.com/plystra/auth/internal/testdb"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestProductionAuthMigrateAndServeUseSeparateDatabaseCredentials(t *testing.T) {
	ctx := t.Context()
	harness, err := testdb.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = harness.Close(context.Background()) })
	database, err := harness.CloneEmpty(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	// Provision the two database roles just as the Docker initialization
	// script does. The Auth schema and its grants come from the real CLI.
	admin, err := pgx.Connect(ctx, database.URL)
	if err != nil {
		t.Fatal("connect to disposable database for role provisioning")
	}
	_, grantErr := admin.Exec(ctx, "GRANT USAGE, CREATE ON SCHEMA public TO plystra_auth_owner")
	_ = admin.Close(ctx)
	if grantErr != nil {
		t.Fatal("provision migration owner schema access:", grantErr)
	}

	dir := t.TempDir()
	binary := filepath.Join(dir, "plystra-auth")
	build := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", binary, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build disposable Auth CLI: %v\n%s", err, output)
	}
	var wrappingKey, dataKey [32]byte
	_, _ = rand.Read(wrappingKey[:])
	_, _ = rand.Read(dataKey[:])
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate signing key:", err)
	}
	encrypted, err := security.EncryptSigningKeyPEM(key, wrappingKey[:])
	if err != nil {
		t.Fatal("encrypt signing key:", err)
	}
	signingFile := filepath.Join(dir, "signing.pem")
	if err := os.WriteFile(signingFile, encrypted, 0600); err != nil {
		t.Fatal("write signing key:", err)
	}
	appURL, ownerURL := publicProcessDatabaseURLs(t, database)
	runtimeEnv := map[string]string{
		"PLYSTRA_AUTH_ENVIRONMENT":                "production",
		"PLYSTRA_AUTH_DATABASE_URL":               appURL,
		"PLYSTRA_AUTH_ISSUER":                     "https://auth.example.test",
		"PLYSTRA_AUTH_SESSION_HMAC_KEYS":          rand.Text() + rand.Text(),
		"PLYSTRA_AUTH_DATA_KEY":                   base64.StdEncoding.EncodeToString(dataKey[:]),
		"PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(wrappingKey[:]),
		"PLYSTRA_AUTH_SIGNING_KEY_FILE":           "/run/signing.pem",
		"PLYSTRA_AUTH_SMTP_HOST":                  "localhost",
		"PLYSTRA_AUTH_SMTP_FROM":                  "auth@example.test",
	}
	const authCLI = "/usr/local/bin/plystra-auth"
	files := testcontainers.WithFiles(
		testcontainers.ContainerFile{HostFilePath: binary, ContainerFilePath: authCLI, FileMode: 0555},
		testcontainers.ContainerFile{HostFilePath: signingFile, ContainerFilePath: "/run/signing.pem", FileMode: 0400},
	)
	ownerEnv := maps.Clone(runtimeEnv)
	ownerEnv["PLYSTRA_AUTH_MIGRATION_DATABASE_URL"] = ownerURL
	migration, err := testcontainers.Run(ctx, "alpine:3.22", files, testcontainers.WithEnv(ownerEnv), testcontainers.WithCmd("sh", "-ec", `
		if error="$(env -u PLYSTRA_AUTH_MIGRATION_DATABASE_URL /usr/local/bin/plystra-auth migrate 2>&1)"; then
			exit 1
		fi
		printf '%s\n' "$error" | grep -Fq 'PLYSTRA_AUTH_MIGRATION_DATABASE_URL is required'
		if error="$(PLYSTRA_AUTH_MIGRATION_DATABASE_URL="$PLYSTRA_AUTH_DATABASE_URL" /usr/local/bin/plystra-auth migrate 2>&1)"; then
			exit 1
		fi
		printf '%s\n' "$error" | grep -Fq 'distinct application and migration roles'
		exec /usr/local/bin/plystra-auth migrate
	`), testcontainers.WithWaitStrategy(wait.ForExit().WithExitTimeout(30*time.Second)))
	testcontainers.CleanupContainer(t, migration)
	if err != nil {
		t.Fatal("start migration job:", err)
	}
	state, err := migration.State(ctx)
	if err != nil || state.ExitCode != 0 {
		t.Fatal("CLI must reject a missing owner URL and migrate the empty database using the supplied owner URL")
	}

	auth, err := testcontainers.Run(ctx, "alpine:3.22", files, testcontainers.WithEnv(runtimeEnv),
		testcontainers.WithCmd(authCLI, "serve"), testcontainers.WithExposedPorts("8080/tcp", "8090/tcp"),
		testcontainers.WithHostConfigModifier(func(config *container.HostConfig) {
			config.PortBindings = network.PortMap{
				network.MustParsePort("8080/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
				network.MustParsePort("8090/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
			}
		}),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/readyz").WithPort("8090/tcp")),
	)
	testcontainers.CleanupContainer(t, auth)
	if err != nil {
		t.Fatal("start production Auth using only the application database URL:", err)
	}
	principal, err := auth.PortEndpoint(ctx, "8080/tcp", "http")
	if err != nil {
		t.Fatal("resolve principal listener:", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, principal+"/.well-known/jwks.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal("query public signing keys:", err)
	}
	defer func() { _ = res.Body.Close() }()
	var keys struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&keys) != nil || len(keys.Keys) != 1 {
		t.Fatal("production Auth did not publish its signing key after application-role startup")
	}
}
