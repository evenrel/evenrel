package config

import (
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestLoadRejectsEveryRequiredSettingWithItsName(t *testing.T) {
	validKey := strings.Repeat("k", 32)
	validDataKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32)))
	validSigningKeyEncryptionKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32)))
	for _, missing := range []string{
		"PLYSTRA_AUTH_DATABASE_URL",
		"PLYSTRA_AUTH_ISSUER",
		"PLYSTRA_AUTH_SESSION_HMAC_KEYS",
		"PLYSTRA_AUTH_DATA_KEY",
		"PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY",
	} {
		t.Run(missing, func(t *testing.T) {
			t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://localhost/auth")
			t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "postgres://localhost/auth")
			t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
			t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", validKey)
			t.Setenv("PLYSTRA_AUTH_DATA_KEY", validDataKey)
			t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", validSigningKeyEncryptionKey)
			t.Setenv("PLYSTRA_AUTH_ENVIRONMENT", "development")
			t.Setenv(missing, "")

			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), missing) {
				t.Fatalf("Load() error = %v, want missing variable %s", err, missing)
			}
		})
	}
}

func TestLoadProductionWithoutMigrationDatabaseURL(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32))))
	t.Setenv("PLYSTRA_AUTH_ENVIRONMENT", "production")
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_FILE", "encrypted.pem")
	t.Setenv("PLYSTRA_AUTH_SMTP_HOST", "smtp.example.test")
	t.Setenv("PLYSTRA_AUTH_SMTP_FROM", "auth@example.test")
	t.Setenv("PLYSTRA_AUTH_HEALTH_ADDR", "127.0.0.1:8090")

	for _, tt := range []struct {
		name string
		dsn  string
		want string
	}{
		{name: "application role", dsn: "postgres://plystra_auth_app@localhost/auth?sslmode=disable"},
		{name: "dedicated login", dsn: "postgres://instance_login@localhost/auth?role=plystra_auth_app"},
		{name: "dedicated login without role", dsn: "postgres://instance_login@localhost/auth", want: "role=plystra_auth_app"},
		{name: "dedicated login with another role", dsn: "postgres://instance_login@localhost/auth?role=unrelated", want: "role=plystra_auth_app"},
		{name: "migration role", dsn: "postgres://plystra_auth_owner@localhost/auth?sslmode=disable", want: "plystra_auth_app"},
		{name: "migration login with application role", dsn: "postgres://plystra_auth_owner@localhost/auth?role=plystra_auth_app", want: "dedicated login"},
		{name: "connection role override", dsn: "postgres://plystra_auth_app@localhost/auth?sslmode=disable&user=plystra_auth_owner", want: "plystra_auth_app"},
		{name: "dedicated connection login override", dsn: "postgres://instance_login@localhost/auth?role=plystra_auth_app&user=another_login", want: "dedicated login"},
		{name: "unspecified role", dsn: "postgres://localhost/auth?sslmode=disable", want: "application role"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLYSTRA_AUTH_DATABASE_URL", tt.dsn)
			config, err := Load()
			if tt.want == "" {
				if err != nil {
					t.Fatal("application-only production configuration returned", err)
				}
				if config.HealthAddr != "127.0.0.1:8090" {
					t.Fatal("application-only production lost its explicit health listen address")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error identifying %s, got %v", tt.want, err)
			}
		})
	}
}

func TestLoadTrustedPrincipalProxyCIDRs(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("PLYSTRA_AUTH_ENVIRONMENT", "development")
	const name = "PLYSTRA_AUTH_PRINCIPAL_TRUSTED_PROXY_CIDRS"
	for _, input := range []string{"", "192.0.2.8/32,2001:db8::1/128"} {
		t.Setenv(name, input)
		c, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		var want []netip.Prefix
		if input != "" {
			want = []netip.Prefix{netip.MustParsePrefix("192.0.2.8/32"), netip.MustParsePrefix("2001:db8::1/128")}
		}
		if !slices.Equal(c.TrustedPrincipalProxies, want) {
			t.Fatalf("configured proxy prefixes = %v, want %v", c.TrustedPrincipalProxies, want)
		}
	}
	for _, input := range []string{"192.0.2.8", "0.0.0.0/0", "::/0", "192.0.2.8/32,", "::ffff:192.0.2.8/128"} {
		t.Setenv(name, input)
		if _, err := Load(); err == nil {
			t.Errorf("invalid trusted prefix %q returned %v", input, err)
		}
	}
}

func TestLoadRejectsProductionWithoutSigningKeyFile(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32))))
	t.Setenv("PLYSTRA_AUTH_ENVIRONMENT", "production")
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_FILE", "")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "signing key file") {
		t.Fatalf("Load() error = %v, want production signing key error", err)
	}
}

func TestLoadRejectsInvalidSigningKeyEncryptionKey(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte("too-short")))

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "signing key encryption key") {
		t.Fatalf("Load() error = %v, want signing key encryption key validation", err)
	}
}

func TestLoadRejectsProductionWhenDatabaseRolesMatch(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://app:secret@localhost/auth")
	t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "postgres://app:secret@localhost/auth")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32))))
	t.Setenv("PLYSTRA_AUTH_ENVIRONMENT", "production")
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_FILE", "encrypted.pem")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "distinct application and migration roles") {
		t.Fatalf("Load() error = %v, want distinct database role validation", err)
	}
}

func TestLoadUsesConfiguredAgentDelegationDepth(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32))))
	t.Setenv("PLYSTRA_AUTH_AGENT_DELEGATION_MAX_DEPTH", "12")

	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.AgentDelegationMaxDepth != 12 {
		t.Fatalf("agent delegation max depth = %d, want 12", c.AgentDelegationMaxDepth)
	}
}

func TestLoadRejectsUnsafeAgentDelegationDepth(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_MIGRATION_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://auth.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32))))
	t.Setenv("PLYSTRA_AUTH_AGENT_DELEGATION_MAX_DEPTH", "65")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "agent delegation max depth") {
		t.Fatalf("Load() error = %v, want delegation depth validation", err)
	}
}

func TestSMTPConfigurationRequiresCompleteCredentialsAndProductionDelivery(t *testing.T) {
	base := Config{
		DatabaseURL:             "postgres://app:secret@localhost/auth",
		MigrationDatabaseURL:    "postgres://migration:secret@localhost/auth",
		Issuer:                  "https://auth.test",
		SessionHMACKeys:         strings.Repeat("k", 32),
		DataKey:                 base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))),
		SigningKeyEncryptionKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32))),
		SigningKeyFile:          "encrypted.pem", AgentDelegationMaxDepth: 8,
		ShutdownTimeout: 10, SMTPPort: 587, Environment: "production",
	}
	if err := base.Validate(); err == nil || !strings.Contains(err.Error(), "PLYSTRA_AUTH_SMTP_HOST") {
		t.Fatalf("production without SMTP = %v", err)
	}
	base.SMTPHost = "smtp.example.test"
	if err := base.Validate(); err == nil || !strings.Contains(err.Error(), "SMTP host/from") {
		t.Fatalf("SMTP without sender = %v", err)
	}
	base.SMTPFrom = "auth@example.test"
	base.SMTPUsername = "user"
	if err := base.Validate(); err == nil || !strings.Contains(err.Error(), "username/password") {
		t.Fatalf("partial SMTP credentials = %v", err)
	}
	base.SMTPPassword = "password"
	if err := base.Validate(); err != nil {
		t.Fatalf("complete production SMTP = %v", err)
	}
	base.SMTPPort = 0
	if err := base.Validate(); err == nil || !strings.Contains(err.Error(), "PLYSTRA_AUTH_SMTP_PORT") {
		t.Fatalf("invalid SMTP port = %v", err)
	}
}

func TestLoadAccountPresentation(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "postgres://localhost/auth")
	t.Setenv("PLYSTRA_AUTH_ISSUER", "https://identity.example.test")
	t.Setenv("PLYSTRA_AUTH_SESSION_HMAC_KEYS", strings.Repeat("k", 32))
	t.Setenv("PLYSTRA_AUTH_DATA_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32))))
	t.Setenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32))))
	t.Setenv("PLYSTRA_AUTH_ENVIRONMENT", "development")
	t.Setenv("PLYSTRA_AUTH_ACCOUNT_NAME", "")
	t.Setenv("PLYSTRA_AUTH_EMAIL_VERIFY_URL", "")
	t.Setenv("PLYSTRA_AUTH_PASSWORD_RESET_URL", "")

	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.AccountName != "EvenRel" || c.EmailVerifyURL != "" || c.PasswordResetURL != "" {
		t.Fatal("unexpected account presentation defaults")
	}

	const verifyURL = "https://accounts.example.test/verify-email"
	const resetURL = "https://accounts.example.test/reset-password"
	t.Setenv("PLYSTRA_AUTH_ACCOUNT_NAME", "Example Workspace")
	t.Setenv("PLYSTRA_AUTH_EMAIL_VERIFY_URL", verifyURL)
	t.Setenv("PLYSTRA_AUTH_PASSWORD_RESET_URL", resetURL)
	c, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.AccountName != "Example Workspace" || c.EmailVerifyURL != verifyURL || c.PasswordResetURL != resetURL {
		t.Fatal("account presentation did not preserve the configured name and URLs")
	}

	for _, name := range []string{"leading and trailing ", "line\nbreak", "issuer:account"} {
		t.Run("invalid name", func(t *testing.T) {
			t.Setenv("PLYSTRA_AUTH_ACCOUNT_NAME", name)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PLYSTRA_AUTH_ACCOUNT_NAME") {
				t.Fatal("invalid account name was not rejected")
			}
		})
	}
	for _, envName := range []string{"PLYSTRA_AUTH_EMAIL_VERIFY_URL", "PLYSTRA_AUTH_PASSWORD_RESET_URL"} {
		t.Run(envName, func(t *testing.T) {
			for _, link := range []string{"/reset", "https:reset", "http://accounts.example.test/reset", "https://user@accounts.example.test/reset", verifyURL + "?next=other", verifyURL + "?", verifyURL + "#old", verifyURL + "#", verifyURL + "\\other"} {
				t.Setenv(envName, link)
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), envName) {
					t.Fatal("invalid account page URL was not rejected")
				}
			}
		})
	}
}
