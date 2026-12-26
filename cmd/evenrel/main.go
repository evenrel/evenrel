package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/approval"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/bootstrap"
	"github.com/evenrel/evenrel/internal/config"
	"github.com/evenrel/evenrel/internal/credential"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/invitation"
	"github.com/evenrel/evenrel/internal/jobs"
	"github.com/evenrel/evenrel/internal/mail"
	"github.com/evenrel/evenrel/internal/member"
	"github.com/evenrel/evenrel/internal/observability"
	"github.com/evenrel/evenrel/internal/operator"
	"github.com/evenrel/evenrel/internal/plane/ops"
	"github.com/evenrel/evenrel/internal/plane/principal"
	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/evenrel/evenrel/internal/pluginhost"
	"github.com/evenrel/evenrel/internal/protocol"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/space"
	"github.com/evenrel/evenrel/internal/store"
)

func main() {
	root := &cobra.Command{Use: "evenrel", Short: "EvenRel identity and authorization service"}
	root.AddCommand(serveCommand(), migrateCommand(), initCommand(), doctorCommand(), verifyCommand(), operatorCommand(), permissionsCommand(), policyCommand(), ssoCommand(), signingKeyCommand(), pluginCommand())
	if err := root.Execute(); err != nil {
		if errors.Is(err, errSAMLTrustAttention) {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func loadConfig() (config.Config, error) { return config.Load() }
func serveCommand() *cobra.Command {
	return &cobra.Command{Use: "serve", Short: "run the HTTP service", RunE: func(cmd *cobra.Command, args []string) error { return serve(cmd.Context()) }}
}
func migrateCommand() *cobra.Command {
	return &cobra.Command{Use: "migrate", Short: "apply forward-only PostgreSQL migrations", RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(os.Getenv("EVENREL_MIGRATION_DATABASE_URL")) == "" {
			return errors.New("EVENREL_MIGRATION_DATABASE_URL is required")
		}
		c, e := loadConfig()
		if e != nil {
			return e
		}
		return store.Migrate(cmd.Context(), c.MigrationDatabaseURL)
	}}
}
func initCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "init", Short: "initialize deployment defaults and create the bootstrap API key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		c, e := loadConfig()
		if e != nil {
			return e
		}
		st, e := store.OpenApplication(cmd.Context(), c)
		if e != nil {
			return e
		}
		defer st.Close()
		result, e := bootstrap.Initialize(cmd.Context(), st, parseKeys(c.SessionHMACKeys)[0])
		if e != nil {
			return e
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "default space: %s\ndefault application: %s\nbootstrap API key (shown once): %s\n", result.SpaceID, result.ApplicationID, result.APIKey)
		return err
	}}
	cmd.AddCommand(initSkillsCommand())
	return cmd
}
func doctorCommand() *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "check configuration and database connectivity", RunE: func(cmd *cobra.Command, args []string) error {
		c, e := loadConfig()
		if e != nil {
			return e
		}
		s, e := store.OpenApplication(cmd.Context(), c)
		if e != nil {
			return e
		}
		defer s.Close()
		fmt.Println("database: ok")
		return nil
	}}
}
func operatorCommand() *cobra.Command {
	var userID, email string
	var passwordStdin bool
	cmd := &cobra.Command{Use: "operator", Short: "manage deployment operators"}
	bootstrap := &cobra.Command{Use: "bootstrap", Short: "create the first operator through the local CLI", RunE: func(cmd *cobra.Command, args []string) error {
		userID = strings.TrimSpace(userID)
		email = strings.TrimSpace(email)
		if (userID == "") == (email == "") || (userID != "" && passwordStdin) || (email != "" && !passwordStdin) {
			return errors.New("provide either --user-id or --email with --password-stdin")
		}
		var password string
		if passwordStdin {
			var err error
			password, err = readBootstrapPassword(cmd.InOrStdin())
			if err != nil {
				return err
			}
		}
		opsSvc, err := openOperatorService(cmd.Context())
		if err != nil {
			return err
		}
		defer opsSvc.Store.Close()
		var result operator.BootstrapResult
		if userID != "" {
			result, err = opsSvc.Bootstrap(cmd.Context(), userID)
		} else {
			result, err = opsSvc.BootstrapNewUser(cmd.Context(), email, password)
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "operator created: %s\noperator TOTP secret (shown once): %s\nbootstrap API key (shown once): %s\n", result.UserID, result.TOTPSecret, result.APIKey)
		return err
	}}
	bootstrap.Flags().StringVar(&userID, "user-id", "", "existing user ID to promote to the first operator")
	bootstrap.Flags().StringVar(&email, "email", "", "email for a new first operator account")
	bootstrap.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the new operator password from standard input")
	cmd.AddCommand(bootstrap, recoverOperatorCommand(), grantWorkspaceOwnerCommand())
	return cmd
}

func openOperatorService(ctx context.Context) (*operator.Service, error) {
	c, err := loadConfig()
	if err != nil {
		return nil, err
	}
	dataKey, err := decodeDataKey(c.DataKey)
	if err != nil {
		return nil, err
	}
	st, err := store.OpenApplication(ctx, c)
	if err != nil {
		return nil, errors.New("cannot connect to the operator database; check EVENREL_DATABASE_URL and the application role")
	}
	factors := &factor.Service{Store: st, DataKey: secret.New(dataKey), AccountName: c.AccountName}
	svc, err := operator.New(st, factors, parseKeys(c.SessionHMACKeys))
	if err != nil {
		st.Close()
		return nil, err
	}
	return svc, nil
}

func readBootstrapPassword(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, security.MaxPasswordBytes+3))
	if err != nil {
		return "", fmt.Errorf("read operator password from standard input: %w", err)
	}
	password := string(raw)
	if strings.HasSuffix(password, "\n") {
		password = strings.TrimSuffix(password, "\n")
		password = strings.TrimSuffix(password, "\r")
	}
	if len(password) == 0 || len(password) > security.MaxPasswordBytes || strings.ContainsAny(password, "\r\n") {
		return "", errors.New("standard input must contain exactly one password line of at most 1024 bytes")
	}
	return password, nil
}
func permissionsCommand() *cobra.Command {
	return &cobra.Command{Use: "permissions", Short: "permission catalog operations"}
}
func policyCommand() *cobra.Command {
	return &cobra.Command{Use: "policy", Short: "authorization policy operations"}
}
func serve(ctx context.Context) error {
	c, e := loadConfig()
	if e != nil {
		return e
	}
	warnSharedPublicOpsListener(slog.Default(), c)
	telemetry, e := observability.New()
	if e != nil {
		return fmt.Errorf("initialize observability: %w", e)
	}
	defer func() { _ = telemetry.Shutdown(context.Background()) }()
	st, e := store.OpenApplication(ctx, c)
	if e != nil {
		return e
	}
	defer st.Close()
	tasks := jobs.New(ctx)
	sessionSvc := &session.Service{Store: st, HMACKeys: parseKeys(c.SessionHMACKeys)}
	signingKeyEncryptionKey, e := decodeDataKey(c.SigningKeyEncryptionKey)
	if e != nil {
		return e
	}
	if c.SigningKeyFile != "" {
		wrappingKey := []byte(signingKeyEncryptionKey)
		seed, err := security.NewSigner(c.SigningKeyFile, c.Issuer, wrappingKey)
		if err != nil {
			return err
		}
		if _, err := st.InitializeSigningKeys(ctx, seed, wrappingKey); err != nil {
			return err
		}
		sessionSvc.LoadSigner = func(ctx context.Context, q *db.Queries) (*security.Signer, error) {
			return store.LoadSigningKeys(ctx, q, c.Issuer, wrappingKey)
		}
	} else {
		sessionSvc.Signer, e = security.GenerateSigner(c.Issuer)
		if e != nil {
			return e
		}
	}
	settings := &space.Service{Store: st}
	authorizationSvc := &authorization.Service{Store: st, MaxDelegationDepth: c.AgentDelegationMaxDepth}
	agentSvc := &agent.Service{Store: st, MaxDelegationDepth: c.AgentDelegationMaxDepth, HMACKeys: parseKeys(c.SessionHMACKeys)}
	agentSvc.RefreshTTL = func(ctx context.Context) (time.Duration, error) {
		v, err := settings.Get(ctx)
		if err != nil {
			return 0, err
		}
		return v.RefreshTokenTTL, nil
	}
	if err := st.Jobs.RegisterAgentExpiry(agentSvc); err != nil {
		return fmt.Errorf("configure agent expiry job: %w", err)
	}
	limiter := &store.RateLimiter{Store: st}
	dataKey, e := decodeDataKey(c.DataKey)
	if e != nil {
		return e
	}
	var mailSvc *mail.Service
	if c.SMTPHost != "" {
		sender, err := mail.NewSMTPTransport(mail.SMTPConfig{
			Host:        c.SMTPHost,
			Port:        c.SMTPPort,
			ImplicitTLS: c.SMTPImplicitTLS,
			From:        c.SMTPFrom,
			Username:    c.SMTPUsername,
			Password:    secret.New(c.SMTPPassword),
		})
		if err != nil {
			return fmt.Errorf("configure SMTP delivery: %w", err)
		}
		mailSvc, err = mail.NewWithAccountPresentation(secret.New(dataKey), st.Jobs, sender, mail.AccountPresentation{
			Name: c.AccountName, VerifyEmailURL: c.EmailVerifyURL, ResetPasswordURL: c.PasswordResetURL,
		})
		if err != nil {
			return fmt.Errorf("configure mail delivery: %w", err)
		}
		if err := st.Jobs.RegisterEmailDelivery(mailSvc); err != nil {
			return fmt.Errorf("configure email job: %w", err)
		}
	}
	issuerURL, err := url.Parse(c.Issuer)
	if err != nil || issuerURL.Hostname() == "" || (issuerURL.Scheme != "https" && (issuerURL.Scheme != "http" || issuerURL.Hostname() != "localhost")) || issuerURL.User != nil || issuerURL.RawQuery != "" || issuerURL.Fragment != "" {
		return errors.New("EVENREL_ISSUER must be an HTTPS URL (HTTP is allowed for localhost) with no user info, query, or fragment")
	}
	passkeys, err := webauthn.New(&webauthn.Config{
		RPID: issuerURL.Hostname(), RPDisplayName: "EvenRel",
		RPOrigins: []string{issuerURL.Scheme + "://" + issuerURL.Host},
	})
	if err != nil {
		return fmt.Errorf("configure passkey relying party: %w", err)
	}
	factorSvc := &factor.Service{Store: st, DataKey: secret.New(dataKey), Limiter: limiter, WebAuthn: passkeys, AccountName: c.AccountName}
	sessionSvc.Factors = factorSvc
	sessionSvc.Settings = func(ctx context.Context) (session.Settings, error) {
		v, e := settings.Get(ctx)
		if e != nil {
			return session.Settings{}, e
		}
		return session.Settings{AccessTTL: v.AccessTokenTTL, RefreshTTL: v.RefreshTokenTTL, RefreshIdleTTL: v.RefreshIdleTTL}, nil
	}
	authorizationSvc.StepUp = sessionSvc
	agentSvc.StepUp = sessionSvc
	factorSvc.StepUp = sessionSvc
	accounts := &account.Service{Store: st, Passwords: security.DefaultPasswordHasher(), Sessions: sessionSvc, Settings: settings, Limiter: limiter, Authorization: authorizationSvc, Mailer: mailSvc}
	if err := st.Jobs.RegisterSignInAttemptExpiry(accounts); err != nil {
		return fmt.Errorf("configure sign-in attempt expiry job: %w", err)
	}
	if err := st.Jobs.RegisterTemporaryDataExpiry(st); err != nil {
		return fmt.Errorf("configure temporary data expiry job: %w", err)
	}
	apps := &application.Service{Store: st, Authorization: authorizationSvc, StepUp: sessionSvc, HMACKeys: parseKeys(c.SessionHMACKeys),
		WorkspaceBootstrap: application.WorkspaceBootstrapPolicy{
			ApplicationID: c.WorkspaceBootstrapApp, OwnerPermissions: c.WorkspaceBootstrapGrants,
			VerifyEmail: c.WorkspaceBootstrapVerifyEmail, AdditionalLimit: c.WorkspaceBootstrapAdditionalLimit,
		},
	}
	if err := apps.UpgradeLegacyKeyHashes(ctx); err != nil {
		return fmt.Errorf("upgrade application API key hashes: %w", err)
	}
	invitationSvc := &invitation.Service{Store: st, Accounts: accounts, Authorization: authorizationSvc}
	approvalSvc := &approval.Service{Store: st, Authorization: authorizationSvc, StepUp: sessionSvc}
	enterpriseSvc := &enterprise.Service{Store: st, Authorization: authorizationSvc, Sessions: sessionSvc, StepUp: sessionSvc, DataKey: secret.New(dataKey), Passwords: security.DefaultPasswordHasher(), Issuer: c.Issuer}
	if err := st.Jobs.RegisterSAMLBrowserExpiry(enterpriseSvc); err != nil {
		return fmt.Errorf("configure SAML browser expiry job: %w", err)
	}
	accounts.SignInPolicy = enterpriseSvc
	accounts.CheckExternalSourceTx = pluginhost.CheckSource
	plugins := &pluginhost.Service{Store: st, DataKey: secret.New(dataKey), StepUp: sessionSvc}
	sessionSvc.SpaceSignInPolicy = enterpriseSvc
	accounts.Invitations = invitationSvc
	hostedOrigin := ""
	if issuerURL.Scheme == "https" {
		hostedOrigin = "https://" + strings.TrimSuffix(strings.ToLower(issuerURL.Host), ":443")
	}
	principalAPI := &principal.API{Plugins: plugins, HostedOrigin: hostedOrigin, Accounts: accounts, Sessions: sessionSvc, Authorization: authorizationSvc, Agents: agentSvc, Invitations: invitationSvc, Factors: factorSvc, Approvals: approvalSvc, Applications: apps, Enterprise: enterpriseSvc}
	serverAPI := &server.API{Applications: apps, Members: &member.Service{Store: st}, Authorization: authorizationSvc, Sessions: sessionSvc, Agents: agentSvc, Approvals: approvalSvc}
	opsSvc, e := operator.New(st, factorSvc, parseKeys(c.SessionHMACKeys))
	if e != nil {
		return e
	}
	opsAPI := &ops.API{Plugins: plugins, Settings: settings, Operators: opsSvc}
	parsers := credential.Validator{
		Principal: credential.PrincipalParser{Sessions: sessionSvc, Agents: agentSvc},
		Server:    credential.ServerParser{Applications: apps},
		Ops:       credential.OpsParser{Operators: opsSvc},
		Directory: enterpriseSvc,
	}
	validateCredential := func(ctx context.Context, plane, raw string) error {
		err := parsers.Validate(ctx, plane, raw)
		if err != nil && credential.Kind(raw) == "application_api_key" && (plane == string(route.Principal) || plane == string(route.Ops)) {
			slog.Warn("application API key presented on non-server plane", "plane", plane, "credential_type", credential.Kind(raw))
		}
		return err
	}
	auditCredentialFailure := func(ctx context.Context, plane route.Plane, credentialType, code string) error {
		if code != "CREDENTIAL_PLANE_MISMATCH" {
			return nil
		}
		return st.InTx(ctx, func(q *db.Queries) error {
			return audit.WriteWithMetadata(ctx, q, "credential", "", "auth.credential.plane_mismatch", string(plane), "failure", map[string]string{
				"credential_type": credentialType,
				"deny_code":       code,
			})
		})
	}
	principalMux, serverMux, opsMux := registerPlaneRoutes(principalAPI, serverAPI, opsAPI,
		protocol.HTTP{Issuer: c.Issuer, HostedOrigin: hostedOrigin, Agents: agentSvc, Accounts: accounts, Applications: apps, Sessions: sessionSvc, Authorization: authorizationSvc, Enterprise: enterpriseSvc})
	for name, mux := range map[string]*route.Mux{
		"principal": principalMux,
		"server":    serverMux,
		"ops":       opsMux,
	} {
		if err := route.Validate(mux); err != nil {
			return fmt.Errorf("validate %s routes: %w", name, err)
		}
	}
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	health := http.NewServeMux()
	registerHealth(health, func(ctx context.Context) error {
		if err := sigCtx.Err(); err != nil {
			return err
		}
		if err := checkReadiness(ctx, st.Pool.Ping, func(ctx context.Context) error {
			return store.CheckMigrationVersion(ctx, st.Pool)
		}, func() error {
			_, err := sessionSvc.JWKS(ctx)
			return err
		}); err != nil {
			return err
		}
		// A probe that began before SIGTERM must not put the replica back in rotation.
		return sigCtx.Err()
	})
	health.Handle("/metrics", telemetry.MetricsHandler())
	principalOriginPolicy := func(ctx context.Context, origin string) (bool, error) {
		if origin == hostedOrigin {
			return true, nil
		}
		v, err := settings.Get(ctx)
		if err != nil {
			return false, err
		}
		for _, allowed := range v.AllowedOrigins {
			if origin == allowed {
				return true, nil
			}
		}
		return false, nil
	}
	principalHandler := otelhttp.NewHandler(route.MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(route.Principal, principalMux, principalOriginPolicy, st, validateCredential, auditCredentialFailure, limiter.Allow, c.TrustedPrincipalProxies...), "principal", otelhttp.WithMeterProvider(telemetry.MeterProvider), otelhttp.WithTracerProvider(telemetry.TracerProvider))
	serverHandler := otelhttp.NewHandler(route.MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(route.Server, serverMux, nil, st, validateCredential, auditCredentialFailure, limiter.Allow), "server", otelhttp.WithMeterProvider(telemetry.MeterProvider), otelhttp.WithTracerProvider(telemetry.TracerProvider))
	opsHandler := otelhttp.NewHandler(route.MiddlewareWithOriginPolicyAndIdempotencyAndCredentialAuditAndRateLimit(route.Ops, opsMux, nil, st, validateCredential, auditCredentialFailure, limiter.Allow), "ops", otelhttp.WithMeterProvider(telemetry.MeterProvider), otelhttp.WithTracerProvider(telemetry.TracerProvider))
	servers := planeServers(c, c.HealthAddr, telemetry.HTTP("principal", principalHandler), telemetry.HTTP("server", serverHandler), telemetry.HTTP("ops", opsHandler), health)
	listeners, err := listenPlanes(sigCtx, servers)
	if err != nil {
		return err
	}
	// River must stay available to in-flight handlers until HTTP drains.
	if err := st.Jobs.Start(ctx); err != nil {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		return fmt.Errorf("start background jobs: %w", err)
	}
	errs := make(chan error, len(servers))
	for i, srv := range servers {
		slog.Info("starting listener", "addr", listeners[i].Addr())
		go func() { errs <- srv.Serve(listeners[i]) }()
	}
	select {
	case <-sigCtx.Done():
		stop()
		if c.DrainDelay > 0 {
			slog.Info("withdrawing readiness before HTTP shutdown", "delay", c.DrainDelay)
			time.Sleep(c.DrainDelay)
		}
	case err = <-errs:
		stop()
	}
	if shutdownErr := shutdownServers(servers, tasks, c.ShutdownTimeout); shutdownErr != nil {
		err = errors.Join(err, fmt.Errorf("drain HTTP: %w", shutdownErr))
		for _, srv := range servers {
			_ = srv.Close()
		}
	}
	jobCtx, cancelJobs := context.WithTimeout(context.Background(), c.ShutdownTimeout)
	defer cancelJobs()
	if jobErr := st.Jobs.Stop(jobCtx); jobErr != nil {
		err = errors.Join(err, fmt.Errorf("stop background jobs: %w", jobErr))
	}
	return err
}

// Bind every plane before starting workers or publishing readiness. A port
// conflict must reject the entire candidate without serving partial traffic.
func listenPlanes(ctx context.Context, servers []*http.Server) ([]net.Listener, error) {
	var lc net.ListenConfig
	listeners := make([]net.Listener, 0, len(servers))
	for _, server := range servers {
		listener, err := lc.Listen(ctx, "tcp", server.Addr)
		if err != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func shutdownServers(servers []*http.Server, tasks *jobs.Runner, timeout time.Duration) error {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	errs := make(chan error, len(servers)+1)
	for _, srv := range servers {
		go func(server *http.Server) { errs <- server.Shutdown(shutdownCtx) }(srv)
	}
	go func() { errs <- tasks.Shutdown(shutdownCtx) }()
	var firstErr error
	for range len(servers) + 1 {
		if err := <-errs; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func warnSharedPublicOpsListener(logger *slog.Logger, c config.Config) {
	if logger == nil || strings.TrimSpace(c.HTTPAddr) == "" || strings.TrimSpace(c.OpsAddr) == "" || strings.TrimSpace(c.HTTPAddr) != strings.TrimSpace(c.OpsAddr) {
		return
	}
	logger.Warn("operations listener shares public listener address", "addr", strings.TrimSpace(c.OpsAddr))
}

func planeServers(c config.Config, healthAddr string, principal, server, ops, health http.Handler) []*http.Server {
	return []*http.Server{
		{Addr: c.HTTPAddr, Handler: principal},
		{Addr: c.ServerAddr, Handler: server},
		{Addr: c.OpsAddr, Handler: ops},
		{Addr: healthAddr, Handler: health},
	}
}

func registerHealth(mux *http.ServeMux, ping func(context.Context) error) {
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if err := ping(r.Context()); err != nil {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"status":"not_ready"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})
}

func checkReadiness(ctx context.Context, ping, migrations func(context.Context) error, signingKey func() error) error {
	if err := ping(ctx); err != nil {
		return err
	}
	if err := migrations(ctx); err != nil {
		return err
	}
	return signingKey()
}

func registerPlaneRoutes(principalAPI *principal.API, serverAPI *server.API, opsAPI *ops.API, protocols protocol.HTTP) (*route.Mux, *route.Mux, *route.Mux) {
	principalMux := route.NewMux()
	serverMux := route.NewMux()
	opsMux := route.NewMux()
	pcfg := route.HumaConfig("EvenRel principal", "1.0.0")
	pcfg.Info.Description = "User and agent authentication"
	scfg := route.HumaConfig("EvenRel server", "1.0.0")
	ocfg := route.HumaConfig("EvenRel operations", "1.0.0")
	principalAPI.Register(humago.New(principalMux, pcfg))
	protocols.Register(principalMux)
	serverAPI.Register(humago.New(serverMux, scfg))
	opsAPI.Register(humago.New(opsMux, ocfg))
	registerJWKS(principalMux, protocols.Sessions)
	return principalMux, serverMux, opsMux
}

func registerJWKS(mux route.HandlerMux, sessions *session.Service) {
	route.RegisterNonJSON(mux, route.NewSpec("jwks", "GET", "/.well-known/jwks.json", route.Principal, "", []route.Subject{route.Public}, route.WithNonJSON()), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		jwks, err := sessions.JWKS(r.Context())
		if err != nil {
			http.Error(w, `{"status":"not_ready"}`, http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(jwks)
	}))
}
func parseKeys(v string) [][]byte {
	var out [][]byte
	for _, part := range strings.Split(v, ",") {
		if strings.TrimSpace(part) != "" {
			out = append(out, []byte(strings.TrimSpace(part)))
		}
	}
	return out
}

func decodeDataKey(value string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(b) != 32 {
		return "", errors.New("data key must be base64 encoded 32 bytes")
	}
	return string(b), nil
}

func rejectCredentialPlane(plane route.Plane, raw string) error {
	return credential.ValidatePrefix(string(plane), raw)
}
