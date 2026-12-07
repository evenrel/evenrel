package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/plystra/auth/internal/security"
	"github.com/plystra/auth/internal/testdb"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const databaseRoleAuthCLI = "/usr/local/bin/plystra-auth"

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

	appURL, ownerURL := publicProcessDatabaseURLs(t, database)
	runtimeEnv, files := productionDatabaseRoleFixture(t, buildDatabaseRoleAuthCLI(t), appURL, "https://auth.example.test")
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
	productionDatabaseRoleJWKS(t, runtimeEnv, files)
}

func TestProductionAuthWithDedicatedDatabaseLogins(t *testing.T) {
	ctx := t.Context()
	harness, err := testdb.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = harness.Close(context.Background()) })
	binary := buildDatabaseRoleAuthCLI(t)

	var databases [2]testdb.Database
	var hostApps, keyIDs [2]string
	for index, suffix := range []string{"a", "b"} {
		database, err := harness.CloneEmpty(ctx)
		if err != nil {
			t.Fatal(err)
		}
		databases[index] = database
		t.Cleanup(func() { _ = database.Close(context.Background()) })
		runtimeURL, migrationURL, hostApp := provisionDedicatedDatabaseLogins(t, database, suffix)
		hostApps[index] = hostApp

		runtimeEnv, files := productionDatabaseRoleFixture(t, binary, runtimeURL, "https://auth-"+suffix+".example.test")
		migrateEnv := maps.Clone(runtimeEnv)
		migrateEnv["PLYSTRA_AUTH_MIGRATION_DATABASE_URL"] = migrationURL
		job, err := testcontainers.Run(ctx, "alpine:3.22", files, testcontainers.WithEnv(migrateEnv),
			testcontainers.WithCmd("sh", "-ec", `
				/usr/local/bin/plystra-auth migrate
				/usr/local/bin/plystra-auth migrate
				env -u PLYSTRA_AUTH_MIGRATION_DATABASE_URL /usr/local/bin/plystra-auth init >/dev/null
			`),
			testcontainers.WithWaitStrategy(wait.ForExit().WithExitTimeout(30*time.Second)),
		)
		testcontainers.CleanupContainer(t, job)
		if err != nil {
			t.Fatal("start the dedicated-role migration and initialization job")
		}
		state, err := job.State(ctx)
		if err != nil || state.ExitCode != 0 {
			t.Fatal("dedicated roles did not complete migration, replay and initialization")
		}
		keyIDs[index] = productionDatabaseRoleJWKS(t, runtimeEnv, files)
	}
	if keyIDs[0] == keyIDs[1] {
		t.Fatal("independently initialized instances published the same signing key")
	}
	for index, database := range databases {
		databaseURL := testRoleURL(t, database.URL)
		crossAccount := testRoleURL(t, hostApps[1-index])
		crossAccount.Path = databaseURL.Path
		for _, dsn := range []string{database.AppURL, crossAccount.String()} {
			conn, err := pgx.Connect(ctx, dsn)
			if err == nil {
				_ = conn.Close(ctx)
				t.Fatal("PostgreSQL accepted a shared application role or another database's login")
			}
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatal("PostgreSQL did not reject the unauthorized database connection")
			}
		}
	}
}

func provisionDedicatedDatabaseLogins(t *testing.T, database testdb.Database, suffix string) (runtimeURL, migrationURL, hostApp string) {
	t.Helper()
	ctx := t.Context()
	appURL, ownerURL := publicProcessDatabaseURLs(t, database)
	admin, err := pgx.Connect(ctx, database.URL)
	if err != nil {
		t.Fatal("connect to the disposable database role fixture")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	app, migration := "instance_login_"+suffix, "instance_migration_"+suffix
	appName, migrationName := pgx.Identifier{app}.Sanitize(), pgx.Identifier{migration}.Sanitize()
	dbName := pgx.Identifier{admin.Config().Database}.Sanitize()
	var appSecret, migrationSecret [32]byte
	_, _ = rand.Read(appSecret[:])
	_, _ = rand.Read(migrationSecret[:])
	appPassword, migrationPassword := hex.EncodeToString(appSecret[:]), hex.EncodeToString(migrationSecret[:])
	_, err = admin.Exec(ctx, `
		CREATE ROLE `+appName+` LOGIN PASSWORD '`+appPassword+`';
		CREATE ROLE `+migrationName+` LOGIN PASSWORD '`+migrationPassword+`';
		GRANT plystra_auth_app TO `+appName+` WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
		GRANT plystra_auth_owner TO `+migrationName+` WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
		REVOKE CONNECT, TEMP ON DATABASE `+dbName+` FROM PUBLIC;
		GRANT CONNECT ON DATABASE `+dbName+` TO `+appName+`, `+migrationName+`;
		GRANT USAGE, CREATE ON SCHEMA public TO plystra_auth_owner
	`)
	if err != nil {
		t.Fatal("provision dedicated test database credentials and permissions")
	}
	applicationDSN := testRoleURL(t, appURL)
	applicationDSN.User = url.UserPassword(app, appPassword)
	query := applicationDSN.Query()
	query.Set("role", "plystra_auth_app")
	applicationDSN.RawQuery = query.Encode()
	migrationDSN := testRoleURL(t, ownerURL)
	migrationDSN.User = url.UserPassword(migration, migrationPassword)
	query = migrationDSN.Query()
	query.Set("role", "plystra_auth_owner")
	migrationDSN.RawQuery = query.Encode()
	hostDSN := testRoleURL(t, database.URL)
	hostDSN.User, hostDSN.RawQuery = applicationDSN.User, applicationDSN.RawQuery
	return applicationDSN.String(), migrationDSN.String(), hostDSN.String()
}

func testRoleURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal("parse disposable database URL")
	}
	return u
}

func buildDatabaseRoleAuthCLI(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "plystra-auth")
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build disposable Auth CLI: %v\n%s", err, output)
	}
	return binary
}

func productionDatabaseRoleFixture(t *testing.T, binary, appURL, issuer string) (map[string]string, testcontainers.ContainerCustomizer) {
	t.Helper()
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
	signingFile := filepath.Join(t.TempDir(), "signing.pem")
	if err := os.WriteFile(signingFile, encrypted, 0600); err != nil {
		t.Fatal("write signing key:", err)
	}
	runtimeEnv := map[string]string{
		"PLYSTRA_AUTH_ENVIRONMENT":                "production",
		"PLYSTRA_AUTH_DATABASE_URL":               appURL,
		"PLYSTRA_AUTH_ISSUER":                     issuer,
		"PLYSTRA_AUTH_SESSION_HMAC_KEYS":          rand.Text() + rand.Text(),
		"PLYSTRA_AUTH_DATA_KEY":                   base64.StdEncoding.EncodeToString(dataKey[:]),
		"PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(wrappingKey[:]),
		"PLYSTRA_AUTH_SIGNING_KEY_FILE":           "/run/signing.pem",
		"PLYSTRA_AUTH_SMTP_HOST":                  "localhost",
		"PLYSTRA_AUTH_SMTP_FROM":                  "auth@example.test",
	}
	files := testcontainers.WithFiles(
		testcontainers.ContainerFile{HostFilePath: binary, ContainerFilePath: databaseRoleAuthCLI, FileMode: 0555},
		testcontainers.ContainerFile{HostFilePath: signingFile, ContainerFilePath: "/run/signing.pem", FileMode: 0400},
	)
	return runtimeEnv, files
}

func productionDatabaseRoleJWKS(t *testing.T, runtimeEnv map[string]string, files testcontainers.ContainerCustomizer) string {
	t.Helper()
	ctx := t.Context()
	auth, err := testcontainers.Run(ctx, "alpine:3.22", files, testcontainers.WithEnv(runtimeEnv),
		testcontainers.WithCmd(databaseRoleAuthCLI, "serve"), testcontainers.WithExposedPorts("8080/tcp", "8090/tcp"),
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
		Keys []struct {
			ID        string `json:"kid"`
			Algorithm string `json:"alg"`
		} `json:"keys"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&keys) != nil || len(keys.Keys) != 1 ||
		keys.Keys[0].ID == "" || keys.Keys[0].Algorithm != "ES256" {
		t.Fatal("production Auth did not publish its signing key after application-role startup")
	}
	return keys.Keys[0].ID
}
