package store_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/plystra/auth/internal/config"
	"github.com/plystra/auth/internal/store"
	"github.com/plystra/auth/internal/testdb"
)

var _ *testdb.Harness

func TestApplicationRoleCanOnlyInsertAndSelectAuditLogs(t *testing.T) {
	ctx := context.Background()
	database, err := rateLimitDB.Clone(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })

	app, err := store.Open(ctx, database.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	var currentRole string
	if err := app.Pool.QueryRow(ctx, "SELECT current_user").Scan(&currentRole); err != nil {
		t.Fatal(err)
	}
	if currentRole != "plystra_auth_app" {
		t.Fatalf("application connection role = %q, want plystra_auth_app", currentRole)
	}
	const auditID = "aud_role_privilege_test"
	if _, err := app.Pool.Exec(ctx, `
		INSERT INTO audit_logs (id, actor_type, action, outcome)
		VALUES ($1, 'test', 'database.role.test', 'success')
	`, auditID); err != nil {
		t.Fatalf("application INSERT audit_logs: %v", err)
	}
	var action string
	if err := app.Pool.QueryRow(ctx, `SELECT action FROM audit_logs WHERE id = $1`, auditID).Scan(&action); err != nil {
		t.Fatalf("application SELECT audit_logs: %v", err)
	}
	if action != "database.role.test" {
		t.Fatalf("audit action = %q", action)
	}
	for _, statement := range []string{
		`UPDATE audit_logs SET action = 'changed' WHERE id = 'aud_role_privilege_test'`,
		`DELETE FROM audit_logs WHERE id = 'aud_role_privilege_test'`,
	} {
		if _, err := app.Pool.Exec(ctx, statement); err == nil {
			t.Fatalf("application role unexpectedly executed %s", statement)
		} else {
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatalf("privilege error for %s = %v, want PostgreSQL 42501", statement, err)
			}
		}
	}
}

func TestProductionRuntimePoolVerifiesPostgreSQLRoles(t *testing.T) {
	ctx := t.Context()
	database, err := rateLimitDB.Clone(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	admin, err := pgx.Connect(ctx, database.URL)
	if err != nil {
		t.Fatal("connect to the test database", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	const login = "runtime_pool_login"
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	password := hex.EncodeToString(secret[:])
	dbName := pgx.Identifier{admin.Config().Database}.Sanitize()
	_, err = admin.Exec(ctx, `
		CREATE ROLE runtime_pool_login LOGIN PASSWORD '`+password+`';
		GRANT plystra_auth_app TO runtime_pool_login WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
		GRANT CONNECT ON DATABASE `+dbName+` TO runtime_pool_login
	`)
	if err != nil {
		t.Fatal("provision the disposable runtime login")
	}
	dsn, err := url.Parse(database.URL)
	if err != nil {
		t.Fatal("parse the disposable runtime database URL")
	}
	dsn.User = url.UserPassword(login, password)
	deployment := config.Config{Environment: "production", DatabaseURL: dsn.String()}

	rejected := func(t *testing.T, expected string) {
		t.Helper()
		st, err := store.OpenApplication(t.Context(), deployment)
		if err == nil {
			st.Close()
			t.Fatal("production pool accepted the incorrect PostgreSQL role")
		}
		if !strings.Contains(err.Error(), expected) {
			t.Fatalf("production pool rejection did not identify %q", expected)
		}
	}
	rejected(t, "effective role")
	query := dsn.Query()
	query.Set("role", config.ApplicationDatabaseRole)
	dsn.RawQuery = query.Encode()
	deployment.DatabaseURL = dsn.String()
	rejected(t, "revoking CONNECT")
	if _, err := admin.Exec(ctx, "REVOKE CONNECT ON DATABASE "+dbName+" FROM PUBLIC"); err != nil {
		t.Fatal("isolate the disposable runtime database", err)
	}

	for _, attribute := range []string{"SUPERUSER", "CREATEDB", "CREATEROLE", "REPLICATION", "BYPASSRLS"} {
		t.Run(attribute, func(t *testing.T) {
			if _, err := admin.Exec(t.Context(), "ALTER ROLE runtime_pool_login "+attribute); err != nil {
				t.Fatal("set the disposable login attribute", err)
			}
			t.Cleanup(func() {
				if _, err := admin.Exec(context.Background(), "ALTER ROLE runtime_pool_login NO"+attribute); err != nil {
					t.Error("restore the disposable login attribute", err)
				}
			})
			rejected(t, "privileged login or application role")
		})
	}

	otherDatabase, err := rateLimitDB.CloneEmpty(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = otherDatabase.Close(context.Background()) })
	otherDSN, err := pgx.ParseConfig(otherDatabase.URL)
	if err != nil {
		t.Fatal("parse the other disposable database URL")
	}
	otherDBName := pgx.Identifier{otherDSN.Database}.Sanitize()
	if _, err := admin.Exec(ctx, `
		CREATE ROLE runtime_pool_other_owner NOLOGIN;
		ALTER DATABASE `+otherDBName+` OWNER TO runtime_pool_other_owner
	`); err != nil {
		t.Fatal("prepare the disposable database owner role", err)
	}
	for _, membership := range []struct {
		name, group, member string
	}{
		{"predefined role on login", "pg_read_all_data", login},
		{"predefined role on application role", "pg_read_all_data", config.ApplicationDatabaseRole},
		{"other database owner role", "runtime_pool_other_owner", login},
	} {
		t.Run(membership.name, func(t *testing.T) {
			if _, err := admin.Exec(t.Context(), "GRANT "+membership.group+" TO "+membership.member+
				" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"); err != nil {
				t.Fatal("set extra membership in the disposable database", err)
			}
			t.Cleanup(func() {
				if _, err := admin.Exec(context.Background(), "REVOKE "+membership.group+" FROM "+membership.member); err != nil {
					t.Error("revoke extra disposable role membership", err)
				}
			})
			rejected(t, "additional database role memberships")
		})
	}
	t.Run("direct ownership of another database", func(t *testing.T) {
		if _, err := admin.Exec(t.Context(), "ALTER DATABASE "+otherDBName+" OWNER TO "+login); err != nil {
			t.Fatal("assign ownership of the other disposable database", err)
		}
		t.Cleanup(func() {
			if _, err := admin.Exec(context.Background(), "ALTER DATABASE "+otherDBName+" OWNER TO runtime_pool_other_owner"); err != nil {
				t.Error("restore ownership of the other disposable database", err)
			}
		})
		rejected(t, "owns a database")
	})

	const grantApplicationRole = "GRANT plystra_auth_app TO runtime_pool_login WITH "
	for _, membership := range []struct {
		name, options, expected string
	}{
		{"application role admin option", "SET TRUE, INHERIT FALSE, ADMIN TRUE", "ADMIN FALSE"},
		{"application role inherit option", "SET TRUE, INHERIT TRUE, ADMIN FALSE", "INHERIT FALSE"},
		{"application role set option missing", "SET FALSE, INHERIT FALSE, ADMIN FALSE", "permission denied to set role"},
	} {
		t.Run(membership.name, func(t *testing.T) {
			if _, err := admin.Exec(t.Context(), grantApplicationRole+membership.options); err != nil {
				t.Fatal("set the disposable application role options", err)
			}
			t.Cleanup(func() {
				if _, err := admin.Exec(context.Background(), grantApplicationRole+"SET TRUE, INHERIT FALSE, ADMIN FALSE"); err != nil {
					t.Error("restore the disposable application role options", err)
				}
			})
			rejected(t, membership.expected)
		})
	}

	st, err := store.OpenApplication(ctx, deployment)
	if err != nil {
		t.Fatal("open the least-privileged production pool", err)
	}
	t.Cleanup(st.Close)
	var sessionUser, currentUser string
	if err := st.Pool.QueryRow(ctx, "SELECT session_user, current_user").Scan(&sessionUser, &currentUser); err != nil {
		t.Fatal("verify the production pool login and effective role", err)
	}
	if sessionUser != login || currentUser != config.ApplicationDatabaseRole {
		t.Fatal("the production pool did not use the dedicated login and application role")
	}
	if _, err := admin.Exec(ctx, `
		GRANT plystra_auth_owner TO runtime_pool_login WITH INHERIT FALSE, SET FALSE, ADMIN FALSE
	`); err != nil {
		t.Fatal("grant the migration role to the disposable login", err)
	}
	st.Pool.Reset()
	if err := st.Pool.Ping(ctx); err == nil || !strings.Contains(err.Error(), "privileged login or application role") {
		t.Fatal("a new physical connection failed to reject the changed role membership")
	}
}
