package pluginhost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/space"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/evenrel/evenrel/internal/testdb"
	"github.com/evenrel/evenrel/plugin"
	"github.com/pquerna/otp/totp"
)

func TestAuthenticationLifecycle(t *testing.T) {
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
	st, err := store.Open(ctx, database.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := st.Pool.Exec(ctx, "UPDATE instance_settings SET registration_mode='open'"); err != nil {
		t.Fatal(err)
	}
	signer, err := security.GenerateSigner("https://issuer.example.org")
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{Store: st, DataKey: secret.New(strings.Repeat("d", 32))}
	sessions := &session.Service{Store: st, Signer: signer, HMACKeys: [][]byte{[]byte(strings.Repeat("h", 32))}, Factors: &factor.Service{Store: st, DataKey: svc.DataKey}, Settings: func(context.Context) (session.Settings, error) {
		return session.Settings{AccessTTL: time.Minute, RefreshTTL: time.Hour, RefreshIdleTTL: 30 * time.Minute}, nil
	}}
	accounts := &account.Service{Store: st, Sessions: sessions, Settings: &space.Service{Store: st}, Authorization: &authorization.Service{Store: st}, CheckExternalSourceTx: CheckSource}
	apply := func(c Change) (Installation, error) {
		var result Installation
		err := st.InTx(ctx, func(q *db.Queries) error {
			var changeErr error
			result, changeErr = svc.Apply(ctx, q, "usr_operator", c)
			return changeErr
		})
		return result, err
	}
	mustApply := func(c Change) Installation {
		t.Helper()
		result, err := apply(c)
		if err != nil {
			t.Fatalf("%s: %v", c.Action, err)
		}
		return result
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := plugin.Example()
	m, err := plugin.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	install := Change{Action: "install", Manifest: raw, Signature: ed25519.Sign(private, raw), PublicKey: public, PublisherFingerprint: fingerprint(public), ClientID: "sample", ClientSecret: secret.New(random()), CallbackBase: "https://issuer.example.org/oidc/providers"}
	if _, err := apply(install); err == nil {
		t.Fatal("signature bypassed trust approval")
	}
	install.TrustDigest = m.TrustDigest()
	row := mustApply(install)
	discover := func(base string) int {
		t.Helper()
		d, err := svc.Discover(ctx, "", base)
		if err != nil {
			t.Fatal(err)
		}
		return len(d.Providers)
	}
	if row.Status != "disabled" || discover("") != 0 {
		t.Fatal("installation was enabled automatically")
	}
	change := func(action string) Change { return Change{Action: action, ID: row.ID, Revision: row.Revision} }
	row = mustApply(change("enable"))
	if discover(install.CallbackBase) != 1 || discover("https://other.example.org") != 0 {
		t.Fatal("wrong callback surface")
	}
	other := install
	other.ClientID = "different-client"
	other.CallbackBase = "https://other.example.org/providers"
	otherRow := mustApply(other)
	if otherRow.ID == row.ID || otherRow.RedirectURI == row.RedirectURI {
		t.Fatal("separate clients shared a namespace")
	}
	otherRow = mustApply(Change{Action: "enable", ID: otherRow.ID, Revision: otherRow.Revision})
	otherRow = mustApply(Change{Action: "uninstall", ID: otherRow.ID, Revision: otherRow.Revision})
	if _, err := apply(Change{Action: "enable", ID: otherRow.ID, Revision: otherRow.Revision}); err == nil {
		t.Fatal("uninstalled source was reactivated")
	}
	if discover(other.CallbackBase) != 0 || discover(install.CallbackBase) != 1 {
		t.Fatal("uninstall affected the wrong source")
	}
	start := Start{RedirectURI: row.RedirectURI, Binding: secret.New(random()), AllowRegistration: true}
	wrong := start
	wrong.RedirectURI += "/other"
	if _, err := svc.BeginAuthentication(ctx, row.ID, Purpose{}, wrong); err == nil {
		t.Fatal("accepted a different callback")
	}
	var challenge, expectedSecret string
	expectedSecret = install.ClientSecret.Value()
	svc.exchange = func(_ plugin.Manifest, _ context.Context, clientID, credential, redirect, code, nonce, verifier string) (plugin.Identity, error) {
		if credential != expectedSecret || clientID != install.ClientID || redirect != row.RedirectURI || challenge != base64.RawURLEncoding.EncodeToString(hash(verifier)) || !validRandom(nonce) || code != "valid" {
			return plugin.Identity{}, errors.New("invalid exchange")
		}
		return plugin.Identity{Subject: "stable", Name: "Example", Email: "ignored@example.org", EmailVerified: true}, nil
	}
	begin := func() Callback {
		t.Helper()
		a, err := svc.BeginAuthentication(ctx, row.ID, Purpose{}, start)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(a.URL)
		if err != nil || u.Query().Get("state") != a.State.Value() || u.Query().Get("code_challenge_method") != "S256" {
			t.Fatal("invalid authorization URL")
		}
		challenge = u.Query().Get("code_challenge")
		return Callback{State: a.State, Binding: start.Binding, RedirectURI: row.RedirectURI, Code: "valid"}
	}
	complete := func(c Callback) account.ExternalLogin {
		t.Helper()
		login, err := svc.Complete(ctx, row.ID, Purpose{}, c)
		if err != nil {
			t.Fatal(err)
		}
		return login
	}
	invalidCallback := func(c Callback) {
		t.Helper()
		if _, err := svc.Complete(ctx, row.ID, Purpose{}, c); err == nil {
			t.Fatal("accepted invalid callback")
		}
	}
	expired := begin()
	if _, err := st.Pool.Exec(ctx, "UPDATE plugin_challenges SET expires_at=now() WHERE state_digest=$1", hash(expired.State.Value())); err != nil {
		t.Fatal(err)
	}
	c := begin()
	if err := st.ExpireTemporaryData(ctx); err != nil {
		t.Fatal(err)
	}
	var intact bool
	err = st.Pool.QueryRow(ctx, "SELECT count(*)=1 AND bool_and(state_digest=$1) FROM plugin_challenges", hash(c.State.Value())).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("expired plugin state retained or pending state lost: %v", err)
	}
	invalidCallback(expired)
	bad := c
	bad.Binding = secret.New(random())
	invalidCallback(bad)
	bad = c
	bad.Issuer = "https://other.example.org"
	invalidCallback(bad)
	invalidCallback(c)
	c = begin()
	bad = c
	bad.Code = "failure"
	invalidCallback(bad)
	invalidCallback(c)
	c = begin()
	login := complete(c)
	invalidCallback(c)
	first, err := accounts.AuthenticateExternal(ctx, login)
	if err != nil || first.Tokens == nil || first.User.Email != "" || first.User.ID == "" {
		t.Fatalf("registration failed: %v", err)
	}
	refresh := func(tokens *session.Tokens, methods ...string) {
		t.Helper()
		next, err := sessions.Refresh(ctx, tokens.RefreshToken)
		if err != nil || next.SessionID != tokens.SessionID || next.RefreshToken == "" || next.RefreshToken == tokens.RefreshToken {
			t.Fatalf("refresh did not rotate within the original session: %v", err)
		}
		claims, active, err := sessions.Introspect(ctx, next.AccessToken, security.DefaultApplicationAudience)
		if err != nil || !active || claims.Subject != first.User.ID || claims.SessionID != next.SessionID ||
			claims.Assurance != len(methods) || !slices.Equal(claims.AMR, methods) {
			t.Fatalf("refresh changed the user or authentication evidence: %v", err)
		}
		*tokens = next
	}
	rejectRefresh := func(tokens *session.Tokens) {
		t.Helper()
		next, err := sessions.Refresh(ctx, tokens.RefreshToken)
		var rejected *apierr.Error
		if !errors.As(err, &rejected) || rejected.Code != "invalid_grant" || next.AccessToken != "" || next.RefreshToken != "" {
			t.Fatal("a retired sign-in method did not reject refresh with invalid_grant")
		}
	}
	c = begin()
	rotate := change("rotate-secret")
	expectedSecret = random()
	rotate.ClientSecret = secret.New(expectedSecret)
	row = mustApply(rotate)
	invalidCallback(c)
	refresh(first.Tokens, "federated")
	if _, err := accounts.AuthenticateExternal(ctx, login); err == nil {
		t.Fatal("account accepted stale configuration")
	}
	if _, err := apply(rotate); err == nil {
		t.Fatal("accepted stale revision")
	}
	upgrade := change("upgrade")
	upgrade.Manifest = bytes.ReplaceAll(raw, []byte("id.example.org"), []byte("other.example.org"))
	upgrade.Signature = ed25519.Sign(private, upgrade.Manifest)
	if _, err := apply(upgrade); err == nil {
		t.Fatal("upgrade changed network trust")
	}
	upgrade.Manifest = bytes.Replace(raw, []byte("1.0.0"), []byte("1.0.1"), 1)
	upgrade.Signature = ed25519.Sign(private, upgrade.Manifest)
	c = begin()
	row = mustApply(upgrade)
	invalidCallback(c)
	refresh(first.Tokens, "federated")
	upgrade.Revision = row.Revision
	upgrade.Manifest = raw
	upgrade.Signature = install.Signature
	if _, err := apply(upgrade); err == nil {
		t.Fatal("downgrade accepted as upgrade")
	}
	again, err := accounts.AuthenticateExternal(ctx, complete(begin()))
	if err != nil || again.User.ID != first.User.ID || again.Tokens == nil {
		t.Fatalf("upgrade lost the user: %v", err)
	}
	rollback := change("rollback")
	rollback.Version = "1.0.0"
	c = begin()
	row = mustApply(rollback)
	invalidCallback(c)
	refresh(first.Tokens, "federated")
	refresh(again.Tokens, "federated")
	impact := func(id string) RemovalImpact {
		t.Helper()
		list, err := List(ctx, st.Queries())
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range list {
			if item.ID == id && item.RemovalImpact != nil {
				return *item.RemovalImpact
			}
		}
		t.Fatal("missing impact preview")
		return RemovalImpact{}
	}
	if got := impact(row.ID); got != (RemovalImpact{LinkedUsers: 1, UsersWithoutAlternative: 1, ActiveSessions: 2}) {
		t.Fatalf("unexpected removal impact: %+v", got)
	}
	for _, action := range []string{"disable", "uninstall"} {
		var conflict *apierr.Error
		if _, err := apply(change(action)); !errors.As(err, &conflict) || conflict.Code != "CONFLICT" {
			t.Fatalf("%s allowed losing the last login method: %v", action, err)
		}
	}
	if _, active, err := sessions.Introspect(ctx, first.Tokens.AccessToken, security.DefaultApplicationAudience); err != nil || !active {
		t.Fatalf("blocked disable revoked a session: %v", err)
	}
	replacement := install
	replacement.ClientID = "replacement"
	staged := mustApply(replacement)
	enableReplacement := Change{Action: "enable", ID: staged.ID, Revision: staged.Revision}
	var duplicateName *apierr.Error
	if _, err := apply(enableReplacement); !errors.As(err, &duplicateName) || duplicateName.Code != "VALIDATION_FAILED" {
		t.Fatal("expected a name conflict on the same callback base")
	}
	// A different callback surface must not count as a usable fallback.
	foreign := mustApply(other)
	foreign = mustApply(Change{Action: "enable", ID: foreign.ID, Revision: foreign.Revision})
	link := func(source Installation) account.ExternalLogin {
		t.Helper()
		proof := account.ExternalLogin{SourceID: source.ID, Subject: "alternate", Version: source.Revision}
		if err := accounts.LinkExternal(ctx, first.User.ID, first.Tokens.SessionID, proof); err != nil {
			t.Fatal(err)
		}
		return proof
	}
	link(foreign)
	if got := impact(row.ID); got.UsersWithoutAlternative != 1 {
		t.Fatal("a login on an unrelated callback surface bypassed protection")
	}
	backup := install
	backup.Manifest = bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("Example"), []byte("Backup")), []byte("example.login"), []byte("backup.login"))
	backup.Signature = ed25519.Sign(private, backup.Manifest)
	backupManifest, err := plugin.Verify(backup.Manifest, public, backup.Signature)
	if err != nil {
		t.Fatal(err)
	}
	backup.TrustDigest = backupManifest.TrustDigest()
	alternate := mustApply(backup)
	setAlternate := func(action string) Change {
		return Change{Action: action, ID: alternate.ID, Revision: alternate.Revision}
	}
	alternate = mustApply(setAlternate("enable"))
	backupLogin := link(alternate)
	if got := impact(row.ID); got.UsersWithoutAlternative != 0 {
		t.Fatal("a linked fallback on this callback surface was ignored")
	}
	// Both previews allow withdrawal. Only one transaction can commit.
	type outcome struct {
		item Installation
		err  error
	}
	startBoth := make(chan struct{})
	done := make(chan outcome, 2)
	for _, request := range []Change{change("disable"), setAlternate("disable")} {
		go func() {
			<-startBoth
			item, err := apply(request)
			done <- outcome{item, err}
		}()
	}
	close(startBoth)
	success, failure := <-done, <-done
	if success.err != nil {
		success, failure = failure, success
	}
	var conflict *apierr.Error
	if success.err != nil || !errors.As(failure.err, &conflict) || conflict.Code != "CONFLICT" {
		t.Fatalf("concurrent withdrawals: %v, %v", success.err, failure.err)
	}
	if success.item.ID == row.ID {
		row = success.item
		row = mustApply(change("enable"))
	} else {
		alternate = success.item
		alternate = mustApply(setAlternate("enable"))
		backupLogin.Version = alternate.Revision
	}
	c = begin()
	row = mustApply(change("disable"))
	invalidCallback(c)
	if _, active, err := sessions.Introspect(ctx, first.Tokens.AccessToken, security.DefaultApplicationAudience); err != nil || active {
		t.Fatalf("session survived disable: %v", err)
	}
	rejectRefresh(first.Tokens)
	migrated, err := accounts.AuthenticateExternal(ctx, backupLogin)
	if err != nil || migrated.User.ID != first.User.ID || migrated.Tokens == nil {
		t.Fatalf("alternative login lost the original user: %v", err)
	}
	if _, err := apply(setAlternate("uninstall")); err == nil {
		t.Fatal("a disabled historical binding counted as a fallback")
	}
	staged = mustApply(enableReplacement)
	rebind := account.ExternalLogin{SourceID: staged.ID, Subject: "new-pairwise-subject", Version: staged.Revision}
	if err := accounts.LinkExternal(ctx, first.User.ID, migrated.Tokens.SessionID, rebind); err != nil {
		t.Fatal(err)
	}
	rebound, err := accounts.AuthenticateExternal(ctx, rebind)
	if err != nil || rebound.User.ID != first.User.ID || rebound.Tokens == nil {
		t.Fatalf("replacement did not resolve to the original user: %v", err)
	}
	mustApply(Change{Action: "disable", ID: staged.ID, Revision: staged.Revision})
	rejectRefresh(rebound.Tokens)
	row = mustApply(change("enable"))
	rejectRefresh(again.Tokens)
	alternate = mustApply(setAlternate("uninstall"))
	rejectRefresh(migrated.Tokens)
	if got := impact(alternate.ID); got.LinkedUsers != 1 || got.ActiveSessions != 0 {
		t.Fatalf("uninstall lost the binding or kept live sessions: %+v", got)
	}
	profile, err := svc.Discover(ctx, first.User.ID, install.CallbackBase)
	if err != nil {
		t.Fatal(err)
	}
	var historical bool
	for _, provider := range profile.Providers {
		if provider.ID == foreign.ID {
			t.Fatal("account discovery included a binding from a different callback surface")
		}
		if provider.ID == alternate.ID {
			historical = provider.Linked && provider.Status == "uninstalled"
		}
	}
	if !historical {
		t.Fatal("the user cannot distinguish an uninstalled method from an available one")
	}
	again, err = accounts.AuthenticateExternal(ctx, complete(begin()))
	if err != nil || again.User.ID != first.User.ID || again.Tokens == nil {
		t.Fatalf("rollback lost the user: %v", err)
	}
	device, err := sessions.Factors.BeginTOTP(ctx, first.User.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	secondStep := func() string {
		t.Helper()
		result, err := accounts.AuthenticateExternal(ctx, complete(begin()))
		if err != nil || result.NextStep != "totp" || result.Tokens != nil || result.AttemptID == "" {
			t.Fatalf("provider did not enforce MFA: %v", err)
		}
		return result.AttemptID
	}
	attempt := secondStep()
	otp, err := totp.GenerateCode(device.Secret.Value(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := accounts.CompleteSignInTOTP(ctx, attempt, otp, nil, "")
	if err != nil || verified.Tokens == nil || verified.User.ID != first.User.ID {
		t.Fatalf("TOTP completion failed: %v", err)
	}
	codes, err := sessions.Factors.GenerateBackupCodesForUser(ctx, first.User.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := accounts.CompleteSignInTOTP(ctx, secondStep(), codes[0], nil, "")
	if err != nil || recovered.Tokens == nil || recovered.User.ID != first.User.ID {
		t.Fatalf("backup code recovery failed: %v", err)
	}
	refresh(verified.Tokens, "federated", "otp")
	refresh(recovered.Tokens, "federated", "backup_code")
	pending := secondStep()
	c = begin()
	mustApply(Change{Action: "revoke-key", PublicKey: public, PublisherFingerprint: fingerprint(public)})
	invalidCallback(c)
	if _, err := accounts.CompleteSignInTOTP(ctx, pending, codes[1], nil, ""); err == nil {
		t.Fatal("pending MFA survived publisher revocation")
	}
	if discover("") != 0 {
		t.Fatal("revoked source still advertised")
	}
	for _, session := range []*session.Tokens{again.Tokens, verified.Tokens, recovered.Tokens} {
		if _, active, err := sessions.Introspect(ctx, session.AccessToken, security.DefaultApplicationAudience); err != nil || active {
			t.Fatalf("session survived revocation: %v", err)
		}
		rejectRefresh(session)
	}
	if _, err := apply(install); err == nil {
		t.Fatal("revoked publisher reinstalled")
	}
}
