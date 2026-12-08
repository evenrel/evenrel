package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/caarlos0/env/v11"
	"github.com/jackc/pgx/v5"
)

const (
	ApplicationDatabaseRole = "plystra_auth_app"
	MigrationDatabaseRole   = "plystra_auth_owner"
)

type Config struct {
	HTTPAddr                 string        `env:"PLYSTRA_AUTH_HTTP_ADDR" envDefault:":8080"`
	ServerAddr               string        `env:"PLYSTRA_AUTH_SERVER_ADDR" envDefault:":8081"`
	OpsAddr                  string        `env:"PLYSTRA_AUTH_OPS_ADDR" envDefault:"127.0.0.1:8082"`
	HealthAddr               string        `env:"PLYSTRA_AUTH_HEALTH_ADDR" envDefault:":8090"`
	DatabaseURL              string        `env:"PLYSTRA_AUTH_DATABASE_URL,required"`
	MigrationDatabaseURL     string        `env:"PLYSTRA_AUTH_MIGRATION_DATABASE_URL"`
	Issuer                   string        `env:"PLYSTRA_AUTH_ISSUER,required"`
	SessionHMACKeys          string        `env:"PLYSTRA_AUTH_SESSION_HMAC_KEYS,required"`
	DataKey                  string        `env:"PLYSTRA_AUTH_DATA_KEY,required"`
	SigningKeyFile           string        `env:"PLYSTRA_AUTH_SIGNING_KEY_FILE"`
	SigningKeyEncryptionKey  string        `env:"PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY,required"`
	SMTPHost                 string        `env:"PLYSTRA_AUTH_SMTP_HOST"`
	SMTPPort                 int           `env:"PLYSTRA_AUTH_SMTP_PORT" envDefault:"587"`
	SMTPImplicitTLS          bool          `env:"PLYSTRA_AUTH_SMTP_IMPLICIT_TLS"`
	SMTPFrom                 string        `env:"PLYSTRA_AUTH_SMTP_FROM"`
	SMTPUsername             string        `env:"PLYSTRA_AUTH_SMTP_USERNAME"`
	SMTPPassword             string        `env:"PLYSTRA_AUTH_SMTP_PASSWORD"`
	AccountName              string        `env:"PLYSTRA_AUTH_ACCOUNT_NAME" envDefault:"EvenRel"`
	EmailVerifyURL           string        `env:"PLYSTRA_AUTH_EMAIL_VERIFY_URL"`
	PasswordResetURL         string        `env:"PLYSTRA_AUTH_PASSWORD_RESET_URL"`
	AgentDelegationMaxDepth  int           `env:"PLYSTRA_AUTH_AGENT_DELEGATION_MAX_DEPTH" envDefault:"8"`
	WorkspaceBootstrapApp    string        `env:"PLYSTRA_AUTH_WORKSPACE_BOOTSTRAP_APPLICATION_ID"`
	WorkspaceBootstrapGrants []string      `env:"PLYSTRA_AUTH_WORKSPACE_BOOTSTRAP_OWNER_PERMISSIONS"`
	ShutdownTimeout          time.Duration `env:"PLYSTRA_AUTH_SHUTDOWN_TIMEOUT" envDefault:"10s"`
	Environment              string        `env:"PLYSTRA_AUTH_ENVIRONMENT" envDefault:"development"`

	WorkspaceBootstrapVerifyEmail     bool `env:"PLYSTRA_AUTH_WORKSPACE_BOOTSTRAP_VERIFY_EMAIL"`
	WorkspaceBootstrapAdditionalLimit int  `env:"PLYSTRA_AUTH_WORKSPACE_BOOTSTRAP_ADDITIONAL_LIMIT"`

	TrustedPrincipalProxies []netip.Prefix `env:"PLYSTRA_AUTH_PRINCIPAL_TRUSTED_PROXY_CIDRS"`
}

func Load() (Config, error) {
	var c Config
	if err := env.Parse(&c); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if strings.TrimSpace(c.HealthAddr) == "" {
		return Config{}, errors.New("PLYSTRA_AUTH_HEALTH_ADDR must be a listen address")
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) Validate() error {
	for _, prefix := range c.TrustedPrincipalProxies {
		if !prefix.IsValid() || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return errors.New("PLYSTRA_AUTH_PRINCIPAL_TRUSTED_PROXY_CIDRS requires IPv4 or IPv6 CIDRs with a nonzero prefix length")
		}
	}
	if strings.TrimSpace(c.DatabaseURL) == "" {
		return errors.New("PLYSTRA_AUTH_DATABASE_URL is required")
	}
	if strings.TrimSpace(c.Issuer) == "" {
		return errors.New("PLYSTRA_AUTH_ISSUER is required")
	}
	if strings.TrimSpace(c.SessionHMACKeys) == "" {
		return errors.New("PLYSTRA_AUTH_SESSION_HMAC_KEYS is required")
	}
	if strings.TrimSpace(c.DataKey) == "" {
		return errors.New("PLYSTRA_AUTH_DATA_KEY is required")
	}
	if strings.TrimSpace(c.SigningKeyEncryptionKey) == "" {
		return errors.New("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY is required")
	}
	keys := strings.Split(c.SessionHMACKeys, ",")
	for i, key := range keys {
		if len([]byte(strings.TrimSpace(key))) < 32 {
			return fmt.Errorf("session HMAC key %d must be at least 32 bytes", i+1)
		}
	}
	data, err := base64.StdEncoding.DecodeString(c.DataKey)
	if err != nil || len(data) != 32 {
		return errors.New("data key must be base64 encoded 32 bytes")
	}
	signingKeyEncryptionKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.SigningKeyEncryptionKey))
	if err != nil || len(signingKeyEncryptionKey) != 32 {
		return errors.New("signing key encryption key must be base64 encoded 32 bytes")
	}
	if c.ShutdownTimeout <= 0 {
		return errors.New("shutdown timeout must be positive")
	}
	if c.AgentDelegationMaxDepth < 1 || c.AgentDelegationMaxDepth > 64 {
		return errors.New("agent delegation max depth must be between 1 and 64")
	}
	if (c.WorkspaceBootstrapApp == "") != (len(c.WorkspaceBootstrapGrants) == 0) {
		return errors.New("workspace bootstrap application and owner permissions must be configured together")
	}
	if c.WorkspaceBootstrapAdditionalLimit < 0 {
		return errors.New("workspace bootstrap additional limit must be nonnegative")
	}
	if c.WorkspaceBootstrapApp == "" && (c.WorkspaceBootstrapVerifyEmail || c.WorkspaceBootstrapAdditionalLimit > 0) {
		return errors.New("workspace bootstrap extensions require a configured application and owner permissions")
	}
	if c.WorkspaceBootstrapApp != "" {
		if !strings.HasPrefix(c.WorkspaceBootstrapApp, "app_") || len(c.WorkspaceBootstrapApp) != 30 || len(c.WorkspaceBootstrapGrants) > 16 {
			return errors.New("workspace bootstrap requires an application ID and at most 16 owner permissions")
		}
		permissions := make(map[string]bool, len(c.WorkspaceBootstrapGrants))
		for _, permission := range c.WorkspaceBootstrapGrants {
			if permission == "" || strings.HasPrefix(permission, "auth.") || len(permission) > 128 ||
				strings.Count(permission, ":") != 1 || strings.TrimSpace(permission) != permission || permissions[permission] {
				return errors.New("workspace bootstrap owner permissions must be distinct business permissions")
			}
			permissions[permission] = true
		}
	}
	if c.SMTPPort < 1 || c.SMTPPort > 65535 {
		return errors.New("PLYSTRA_AUTH_SMTP_PORT must be between 1 and 65535")
	}
	if (c.SMTPHost == "") != (c.SMTPFrom == "") || (c.SMTPUsername == "") != (c.SMTPPassword == "") {
		return errors.New("SMTP host/from and username/password must be configured together")
	}
	if len(c.AccountName) > 100 || strings.TrimSpace(c.AccountName) != c.AccountName ||
		strings.ContainsFunc(c.AccountName, func(r rune) bool { return r == ':' || !unicode.IsPrint(r) }) {
		return errors.New("PLYSTRA_AUTH_ACCOUNT_NAME must be a display name of at most 100 bytes without colons, control characters, or surrounding whitespace")
	}
	for _, link := range []struct{ name, value string }{
		{"PLYSTRA_AUTH_EMAIL_VERIFY_URL", c.EmailVerifyURL},
		{"PLYSTRA_AUTH_PASSWORD_RESET_URL", c.PasswordResetURL},
	} {
		if link.value == "" {
			continue
		}
		u, err := url.Parse(link.value)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" ||
			strings.ContainsAny(link.value, "#\\") || strings.ContainsFunc(link.value, unicode.IsSpace) {
			return fmt.Errorf("%s must be an absolute HTTPS URL without user info, query, or fragment", link.name)
		}
	}
	if strings.EqualFold(c.Environment, "production") && strings.TrimSpace(c.SigningKeyFile) == "" {
		return errors.New("signing key file is required in production")
	}
	if strings.EqualFold(c.Environment, "production") {
		if err := c.validateProductionDatabaseRoles(); err != nil {
			return err
		}
		if c.SMTPHost == "" {
			return errors.New("PLYSTRA_AUTH_SMTP_HOST and PLYSTRA_AUTH_SMTP_FROM are required in production")
		}
	}
	return nil
}

func (c Config) RequiresApplicationDatabaseRole() bool {
	return strings.EqualFold(c.Environment, "production") && strings.TrimSpace(c.MigrationDatabaseURL) == ""
}

func (c Config) validateProductionDatabaseRoles() error {
	applicationURL, err := url.Parse(c.DatabaseURL)
	if err != nil || applicationURL.User == nil || applicationURL.User.Username() == "" {
		return errors.New("PLYSTRA_AUTH_DATABASE_URL must identify the application role in production")
	}
	applicationRole := applicationURL.User.Username()
	if c.RequiresApplicationDatabaseRole() {
		connection, err := pgx.ParseConfig(c.DatabaseURL)
		if err == nil && connection.User == applicationRole {
			if applicationRole == ApplicationDatabaseRole ||
				(applicationRole != MigrationDatabaseRole &&
					applicationURL.Query().Get("role") == ApplicationDatabaseRole &&
					connection.RuntimeParams["role"] == ApplicationDatabaseRole) {
				return nil
			}
		}
		return fmt.Errorf("PLYSTRA_AUTH_DATABASE_URL must log in as %s or request role=%s from a dedicated login in production when the migration URL is omitted",
			ApplicationDatabaseRole, ApplicationDatabaseRole)
	}
	migrationURL, err := url.Parse(c.MigrationDatabaseURL)
	if err != nil || migrationURL.User == nil || migrationURL.User.Username() == "" {
		return errors.New("production database URLs must identify distinct application and migration roles")
	}
	if applicationRole == migrationURL.User.Username() {
		return errors.New("production database URLs must use distinct application and migration roles")
	}
	return nil
}
