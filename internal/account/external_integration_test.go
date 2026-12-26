package account

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/space"
	"github.com/evenrel/evenrel/internal/stepup"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/pquerna/otp/totp"
)

func externalFixture(t *testing.T) (*Service, ExternalLogin, ExternalLogin) {
	t.Helper()
	ctx := t.Context()
	st := newAccountStore(t)
	if _, err := st.Pool.Exec(ctx, `
		UPDATE instance_settings SET registration_mode = 'open';
		INSERT INTO plugin_publishers (public_key) VALUES (repeat('p', 32)::bytea);
		INSERT INTO plugin_releases (publisher, plugin_id, version, manifest, signature)
		SELECT public_key, 'test.login', '1.0.0', 'test', repeat('s', 64)::bytea FROM plugin_publishers;
		INSERT INTO plugin_sources (publisher, plugin_id, version, display_name, trust_digest, client_id, callback_base, encrypted_secret, status)
		SELECT publisher, plugin_id, version, client, 'test', client, 'https://api.example.test', 'test', 'enabled'
		FROM plugin_releases CROSS JOIN unnest(ARRAY['client-a', 'client-b']) client;
	`); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Queries().ListPluginSources(ctx, db.ListPluginSourcesParams{})
	if err != nil || len(rows) != 2 {
		t.Fatalf("test sources: %v", err)
	}
	signer, err := security.GenerateSigner("https://auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	factors := &factor.Service{Store: st, DataKey: secret.New(strings.Repeat("d", 32))}
	sessions := &session.Service{
		Store: st, Signer: signer, Factors: factors, HMACKeys: [][]byte{[]byte(strings.Repeat("h", 32))},
		Settings: func(context.Context) (session.Settings, error) {
			return session.Settings{AccessTTL: time.Minute, RefreshTTL: time.Hour, RefreshIdleTTL: 30 * time.Minute}, nil
		},
	}
	factors.StepUp = sessions
	accounts := &Service{Store: st, Sessions: sessions, Settings: &space.Service{Store: st}, Authorization: &authorization.Service{Store: st},
		Passwords: security.DefaultPasswordHasher(),
		CheckExternalSourceTx: func(ctx context.Context, q *db.Queries, id string, version int64) error {
			var source pgtype.UUID
			if err := source.Scan(id); err != nil {
				return err
			}
			_, err := q.CheckPluginSource(ctx, db.CheckPluginSourceParams{ID: source, Revision: version})
			return err
		},
	}
	first := ExternalLogin{SourceID: rows[0].PluginSource.ID.String(), Version: 1, Subject: "caseSensitive", AllowRegistration: true}
	second := first
	second.SourceID = rows[1].PluginSource.ID.String()
	return accounts, first, second
}

func TestExternalNamespacesAndNoImplicitEmailLinking(t *testing.T) {
	ctx := t.Context()
	s, first, second := externalFixture(t)
	first.Email = "unverified@example.test"
	first.RequireVerifiedEmail = true
	_, err := s.AuthenticateExternal(ctx, first)
	assertAccountError(t, err, "EMAIL_VERIFICATION_REQUIRED")
	first.RequireVerifiedEmail = false
	a, err := s.AuthenticateExternal(ctx, first)
	if err != nil || a.Tokens == nil || a.User.Email != "" || a.User.EmailVerified {
		t.Fatalf("email-less registration failed: %v", err)
	}
	b, err := s.AuthenticateExternal(ctx, second)
	if err != nil || b.User.ID == a.User.ID {
		t.Fatalf("equal subjects across different sources were not isolated: %v", err)
	}
	first.RequireVerifiedEmail = true
	if known, err := s.AuthenticateExternal(ctx, first); err != nil || known.User.ID != a.User.ID {
		t.Fatalf("email requirement changed an existing user's login: %v", err)
	}
	first.Email, first.EmailVerified = "new@example.test", true
	again, err := s.AuthenticateExternal(ctx, first)
	if err != nil || again.User.ID != a.User.ID || again.User.Email != "" {
		t.Fatalf("existing identity changed with provider email: %v", err)
	}
	first.Subject = strings.ToLower(first.Subject)
	c, err := s.AuthenticateExternal(ctx, first)
	if err != nil || c.User.ID == a.User.ID || c.User.Email != first.Email || !c.User.EmailVerified {
		t.Fatalf("subject case or trusted email was lost: %v", err)
	}
	var passwordless bool
	if err := s.Store.Pool.QueryRow(ctx, "SELECT password_hash IS NULL FROM users WHERE id=$1", c.User.ID).Scan(&passwordless); err != nil || !passwordless {
		t.Fatalf("a password was synthesized: %v", err)
	}
	if token, err := s.RequestPasswordReset(ctx, c.User.Email); err != nil || token != "" {
		t.Fatalf("provider email created a password reset path: %v", err)
	}
	if err := s.RequirePasswordReset(ctx, "operator", "usr_admin", c.User.ID); !hasAccountCode(err, "CONFLICT") {
		t.Fatalf("forced password reset on a passwordless account: %v", err)
	}
	if _, err := s.Login(ctx, LoginInput{Email: c.User.Email}); !hasAccountCode(err, "invalid_credentials") {
		t.Fatalf("empty-password sign-in: %v", err)
	}
	second.Email, second.EmailVerified, second.Subject = first.Email, true, "other"
	_, err = s.AuthenticateExternal(ctx, second)
	assertAccountError(t, err, "conflict")
	if err := insertAccountUser(ctx, s.Store, "usr_existing", "existing@example.test", "active"); err != nil {
		t.Fatal(err)
	}
	second.Email = "existing@example.test"
	_, err = s.AuthenticateExternal(ctx, second)
	assertAccountError(t, err, "conflict")
	second.AllowRegistration = false
	_, err = s.AuthenticateExternal(ctx, second)
	assertAccountError(t, err, "forbidden")
	if _, err := s.Store.Pool.Exec(ctx, "UPDATE instance_settings SET registration_mode = 'closed'"); err != nil {
		t.Fatal(err)
	}
	second.AllowRegistration = true
	_, err = s.AuthenticateExternal(ctx, second)
	assertAccountError(t, err, "forbidden")
	if _, err := s.AuthenticateExternal(ctx, first); err != nil {
		t.Fatalf("closed registration blocked existing users: %v", err)
	}
}

func TestExternalEnrollmentRequiresFreshEvidenceAndUsableCredentials(t *testing.T) {
	ctx := t.Context()
	s, first, _ := externalFixture(t)
	first.Name = "External Name"
	a, err := s.AuthenticateExternal(ctx, first)
	if err != nil || a.Tokens == nil {
		t.Fatalf("registration: %v", err)
	}
	profile, err := s.Me(ctx, security.Claims{Subject: a.User.ID})
	if err != nil || profile.DisplayName != first.Name || profile.Email != "" || profile.EmailVerified {
		t.Fatalf("passwordless profile: %v", err)
	}
	create, err := stepup.DigestValue(map[string]string{"kind": "totp", "name": "phone"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Pool.Exec(ctx, "UPDATE sessions SET auth_time=now()-interval '6 minutes' WHERE id=$1", a.Tokens.SessionID); err != nil {
		t.Fatal(err)
	}
	assertAccountError(t, s.Sessions.StepUpFirstTOTP(ctx, a.Tokens.AccessToken, "", create), "UNAUTHENTICATED")
	refreshed, err := s.Sessions.Refresh(ctx, a.Tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	assertAccountError(t, s.Sessions.StepUpFirstTOTP(ctx, refreshed.AccessToken, "", create), "UNAUTHENTICATED")
	s.Sessions.Factors.WebAuthn, err = webauthn.New(&webauthn.Config{
		RPID: "auth.example.test", RPDisplayName: "EvenRel", RPOrigins: []string{"https://auth.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := s.Sessions.Factors.BeginTOTP(ctx, a.User.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	digest, err := stepup.DigestValue(map[string]string{"kind": "passkey", "name": "device"})
	if err != nil {
		t.Fatal(err)
	}
	req := session.StepUpRequirement{SessionID: refreshed.SessionID, Operation: "me.factors.create", Digest: digest}
	if err := s.Sessions.StepUp(ctx, refreshed.AccessToken, code, req.Operation, digest); err != nil {
		t.Fatal(err)
	}
	_, err = s.Sessions.Factors.BeginPasskeyEnrollment(session.WithStepUpRequirement(ctx, req), a.User.ID, req.SessionID, "device")
	assertAccountError(t, err, "CONFLICT")
}

func TestExternalMFARecoveryAndRevisionChecks(t *testing.T) {
	ctx := t.Context()
	s, first, _ := externalFixture(t)
	bindingFailure := errors.New("expired interaction")
	first.BindBrowser = func(context.Context, *db.Queries, string, string) error { return bindingFailure }
	if failed, err := s.AuthenticateExternal(ctx, first); !errors.Is(err, bindingFailure) || failed.Tokens != nil {
		t.Fatalf("failed browser transaction leaked a session: %v", err)
	}
	first.AllowRegistration, first.BindBrowser = false, nil
	if _, err := s.AuthenticateExternal(ctx, first); !hasAccountCode(err, "forbidden") {
		t.Fatalf("failed interaction left a user identity: %v", err)
	}
	first.AllowRegistration = true
	a, err := s.AuthenticateExternal(ctx, first)
	if err != nil || a.Tokens == nil {
		t.Fatalf("registration: %v", err)
	}
	create, err := stepup.DigestValue(map[string]string{"kind": "totp", "name": "phone"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Sessions.StepUpFirstTOTP(ctx, a.Tokens.AccessToken, "", create); err != nil {
		t.Fatal(err)
	}
	req := session.StepUpRequirement{SessionID: a.Tokens.SessionID, Operation: "me.factors.create", Digest: create}
	enrollment, err := s.Sessions.Factors.PrepareTOTPEnrollment(session.WithStepUpRequirement(ctx, req), a.User.ID, a.Tokens.SessionID, "", "phone")
	if err != nil || !strings.Contains(enrollment.URI, a.User.ID) {
		t.Fatalf("email-less TOTP setup: %v", err)
	}
	code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Sessions.Factors.ConfirmTOTPEnrollment(ctx, a.User.ID, a.Tokens.SessionID, enrollment.ID, code); err != nil {
		t.Fatal(err)
	}
	if err := s.Sessions.StepUpFirstTOTP(ctx, a.Tokens.AccessToken, "", create); !hasAccountCode(err, "MFA_REQUIRED") {
		t.Fatalf("existing factor could be bypassed: %v", err)
	}
	var boundAttempt string
	first.IPString, first.UserAgent = "192.0.2.25", "test/browser"
	first.BindBrowser = func(_ context.Context, _ *db.Queries, attempt, sid string) error {
		if attempt == "" || sid != "" {
			return errors.New("session issued before MFA")
		}
		boundAttempt = attempt
		return nil
	}
	pending, err := s.AuthenticateExternal(ctx, first)
	if err != nil || pending.NextStep != "totp" || pending.Tokens != nil || pending.AttemptID != boundAttempt {
		t.Fatalf("MFA binding: %v", err)
	}
	assertNoAttemptNetworkDetails(t, s, pending.AttemptID)
	if _, err := s.CompleteSignIn(ctx, pending.AttemptID, "", nil, ""); !hasAccountCode(err, "invalid_grant") {
		t.Fatalf("external sign-in accepted a password: %v", err)
	}
	code, err = totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	mfa, err := s.CompleteSignInTOTP(ctx, pending.AttemptID, code, nil, "")
	if err != nil || mfa.Tokens == nil {
		t.Fatalf("MFA completion: %v", err)
	}
	verify := func(result AuthResult, method string) {
		t.Helper()
		claims, err := s.Sessions.VerifyAccess(ctx, result.Tokens.AccessToken)
		if err != nil || claims.Subject != a.User.ID || claims.Assurance != 2 || !slices.Equal(claims.AMR, []string{"federated", method}) {
			t.Fatalf("wrong session evidence: %v", err)
		}
		var source string
		if err := s.Store.Pool.QueryRow(ctx, "SELECT external_source_id::text FROM sessions WHERE id=$1", result.Tokens.SessionID).Scan(&source); err != nil || source != first.SourceID {
			t.Fatalf("lost source on MFA completion: %v", err)
		}
	}
	verify(mfa, "otp")
	if _, err := s.Store.Pool.Exec(ctx, "UPDATE sign_in_attempts SET expires_at=now() WHERE id=$1", pending.AttemptID); err != nil {
		t.Fatal(err)
	}
	if err := s.ScrubExpiredSignInAttempts(ctx); err != nil {
		t.Fatal(err)
	}
	var minimized bool
	err = s.Store.Pool.QueryRow(ctx, `SELECT user_id IS NULL AND email_normalized='' AND consumed_at IS NOT NULL
		AND external_source_id=$2 AND external_version=$3 FROM sign_in_attempts WHERE id=$1`,
		pending.AttemptID, first.SourceID, first.Version).Scan(&minimized)
	if err != nil || !minimized {
		t.Fatalf("external MFA attempt cleanup: %v", err)
	}
	verify(mfa, "otp")
	codes, err := s.Sessions.Factors.GenerateBackupCodesForUser(ctx, a.User.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := s.AuthenticateExternal(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Pool.Exec(ctx, "UPDATE plugin_sources SET revision=revision+1 WHERE id=$1", first.SourceID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteSignInTOTP(ctx, stale.AttemptID, codes[0], nil, ""); err == nil {
		t.Fatal("revision change did not invalidate pending challenge")
	}
	first.Version++
	pending, err = s.AuthenticateExternal(ctx, first)
	if err != nil || pending.User.ID != a.User.ID {
		t.Fatalf("normal upgrade lost the identity: %v", err)
	}
	broken := WithSignInSessionBinding(ctx, func(context.Context, *db.Queries, string, string) error { return bindingFailure })
	if _, err := s.CompleteSignInTOTP(broken, pending.AttemptID, codes[0], nil, ""); !errors.Is(err, bindingFailure) {
		t.Fatalf("browser failure was ignored: %v", err)
	}
	recovered, err := s.CompleteSignInTOTP(ctx, pending.AttemptID, codes[0], nil, "")
	if err != nil || recovered.Tokens == nil {
		t.Fatalf("recovery failed: %v", err)
	}
	verify(recovered, "backup_code")
	if err := s.Sessions.StepUp(ctx, recovered.Tokens.AccessToken, codes[0], req.Operation, create); !hasAccountCode(err, "UNAUTHENTICATED") {
		t.Fatalf("backup code replay: %v", err)
	}
	if err := s.Sessions.StepUp(ctx, recovered.Tokens.AccessToken, codes[1], "me.providers.unlink", create); !hasAccountCode(err, "UNAUTHENTICATED") {
		t.Fatalf("backup code approved a different operation: %v", err)
	}
	if err := s.Sessions.StepUp(ctx, recovered.Tokens.AccessToken, codes[1], req.Operation, create); err != nil {
		t.Fatal(err)
	}
	req.SessionID = recovered.Tokens.SessionID
	if _, err := s.Sessions.Factors.PrepareTOTPEnrollment(session.WithStepUpRequirement(ctx, req), a.User.ID, req.SessionID, "", "phone"); err != nil {
		t.Fatalf("could not replace lost authenticator: %v", err)
	}
}

func TestConcurrentExternalUnlinksKeepOneUsableMethod(t *testing.T) {
	ctx := t.Context()
	s, first, second := externalFixture(t)
	a, err := s.AuthenticateExternal(ctx, first)
	if err != nil || a.Tokens == nil {
		t.Fatalf("registration: %v", err)
	}
	if err := s.LinkExternal(ctx, a.User.ID, a.Tokens.SessionID, second); err != nil {
		t.Fatal(err)
	}
	b, err := s.AuthenticateExternal(ctx, second)
	if err != nil || b.Tokens == nil || b.User.ID != a.User.ID {
		t.Fatalf("linked sign-in: %v", err)
	}
	enrollment, err := s.Sessions.Factors.BeginTOTP(ctx, a.User.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	type attempt struct {
		sourceID string
		proof    session.StepUpRequirement
	}
	var attempts []attempt
	for i, login := range []ExternalLogin{first, second} {
		tokens := []*session.Tokens{a.Tokens, b.Tokens}[i]
		code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC().Add(time.Duration(i)*30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		digest, err := stepup.DigestValue(map[string]string{"id": login.SourceID})
		if err != nil {
			t.Fatal(err)
		}
		proof := session.StepUpRequirement{SessionID: tokens.SessionID, Operation: "me.providers.unlink", Digest: digest}
		if err := s.Sessions.StepUp(ctx, tokens.AccessToken, code, proof.Operation, digest); err != nil {
			t.Fatal(err)
		}
		attempts = append(attempts, attempt{sourceID: login.SourceID, proof: proof})
	}
	start := make(chan struct{})
	results := make(chan error, len(attempts))
	for _, current := range attempts {
		go func() {
			<-start
			results <- s.UnlinkExternal(session.WithStepUpRequirement(ctx, current.proof), a.User.ID, current.proof.SessionID, current.sourceID)
		}()
	}
	close(start)
	one, two := <-results, <-results
	if one == nil {
		one, two = two, one
	}
	if !hasAccountCode(one, "CONFLICT") || two != nil {
		t.Fatalf("expected one successful unlink and one conflict: %v, %v", one, two)
	}
	links, err := s.Store.Queries().ListUserExternalSources(ctx, db.ListUserExternalSourcesParams{UserID: a.User.ID})
	if err != nil || len(links) != 1 {
		t.Fatalf("remaining sign-in methods = %d, error: %v", len(links), err)
	}
}

func TestExternalLinkAndLastMethodGuard(t *testing.T) {
	ctx := t.Context()
	s, first, second := externalFixture(t)
	a, err := s.AuthenticateExternal(ctx, first)
	if err != nil || a.Tokens == nil {
		t.Fatalf("registration: %v", err)
	}
	sid, uid := a.Tokens.SessionID, a.User.ID
	if err := s.UnlinkExternal(ctx, uid, sid, first.SourceID); !hasAccountCode(err, "STEP_UP_REQUIRED") {
		t.Fatalf("unlink without step-up: %v", err)
	}
	if err := s.LinkExternal(ctx, uid, "ses_wrong", second); !hasAccountCode(err, "UNAUTHENTICATED") {
		t.Fatalf("binding used a different session: %v", err)
	}
	enrollment, err := s.Sessions.Factors.BeginTOTP(ctx, uid, "")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	digest, err := stepup.DigestValue(map[string]string{"id": first.SourceID})
	if err != nil {
		t.Fatal(err)
	}
	proof := session.StepUpRequirement{SessionID: sid, Operation: "me.providers.unlink", Digest: digest}
	if err := s.Sessions.StepUp(ctx, a.Tokens.AccessToken, code, proof.Operation, digest); err != nil {
		t.Fatal(err)
	}
	unlink := func() error {
		return s.UnlinkExternal(session.WithStepUpRequirement(ctx, proof), uid, sid, first.SourceID)
	}
	assertAccountError(t, unlink(), "CONFLICT")
	if err := s.LinkExternal(ctx, uid, sid, second); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Pool.Exec(ctx, "UPDATE plugin_sources SET status='disabled' WHERE id=$1", second.SourceID); err != nil {
		t.Fatal(err)
	}
	assertAccountError(t, unlink(), "CONFLICT")
	if _, err := s.Store.Pool.Exec(ctx, "UPDATE plugin_sources SET status='enabled' WHERE id=$1", second.SourceID); err != nil {
		t.Fatal(err)
	}
	pending, err := s.AuthenticateExternal(ctx, first)
	if err != nil || pending.AttemptID == "" {
		t.Fatal("missing pending sign-in")
	}
	if err := unlink(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sessions.Refresh(ctx, a.Tokens.RefreshToken); err == nil {
		t.Fatal("unlink left an active refresh token")
	}
	if _, err := s.CompleteSignInTOTP(ctx, pending.AttemptID, code, nil, ""); !hasAccountCode(err, "invalid_grant") {
		t.Fatalf("unlink left a pending sign-in: %v", err)
	}
	second.AllowRegistration = false
	if next, err := s.AuthenticateExternal(ctx, second); err != nil || next.User.ID != uid || next.AttemptID == "" {
		t.Fatalf("linked source did not preserve the original user and MFA: %v", err)
	}
}
