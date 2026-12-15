package ops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/operator"
	"github.com/evenrel/evenrel/internal/pluginhost"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/space"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/evenrel/evenrel/internal/testdb"
	"github.com/evenrel/evenrel/plugin"
	"github.com/pquerna/otp/totp"
)

func TestSingleOperatorCompletesEveryOperationOverHTTPS(t *testing.T) {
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
	keys := make([]byte, 64)
	if _, err := rand.Read(keys); err != nil {
		t.Fatal(err)
	}
	factors := &factor.Service{Store: st, DataKey: secret.New(string(keys[:32]))}
	operators, err := operator.New(st, factors, [][]byte{keys[32:]})
	if err != nil {
		t.Fatal(err)
	}
	const email = "owner@example.test"
	password := rand.Text()
	owner, err := operators.BootstrapNewUser(ctx, email, password)
	if err != nil {
		t.Fatal(err)
	}
	// Only the first operator authenticates. Supply unprivileged target
	// accounts and two pending publisher requests for the disposition routes.
	if _, err := st.Pool.Exec(ctx, `
        INSERT INTO users (id, email, email_normalized, password_hash, status)
            VALUES ('usr_delegate', 'delegate@example.test', 'delegate@example.test', 'unused', 'active'),
                   ('usr_target', 'account@example.test', 'account@example.test', 'unused', 'active');
        INSERT INTO sessions (id,user_id,token_hash,expires_at)
            VALUES ('ses_target','usr_target',decode(repeat('15',32),'hex'),now()+interval '1 hour');
        INSERT INTO spaces (id,name,slug) VALUES ('spc_review','Publisher','publisher');
        INSERT INTO applications (id,space_id,name,client_id,visibility,review_status,pending_manifest_permissions)
            VALUES ('app_approved','spc_review','First','approved','public','pending','["auth.authz:check"]'),
                   ('app_rejected','spc_review','Second','rejected','public','pending','["auth.authz:check"]');`); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	before := len(route.Specs())
	plugins := &pluginhost.Service{Store: st, DataKey: factors.DataKey}
	(&API{Operators: operators, Plugins: plugins, Settings: &space.Service{Store: st}}).Register(humago.New(mux, route.HumaConfig("ops", "1")))
	specs := make(map[string]route.Declaration)
	for _, spec := range route.Specs()[before:] {
		specs[spec.Name] = spec
	}
	server := httptest.NewTLSServer(route.Middleware(route.Ops, mux))
	t.Cleanup(server.Close)

	var token string
	call := func(operation, id, query string, body any, want int) ([]byte, time.Duration) {
		t.Helper()
		spec, ok := specs[operation]
		if !ok {
			t.Fatalf("missing declaration for %s", operation)
		}
		var data []byte
		if body != nil {
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			data = encoded
		}
		req, err := http.NewRequestWithContext(ctx, spec.Method, server.URL+strings.Replace(spec.Path, "{id}", id, 1)+query, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		result, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		if operation == "ops.auth.step_up" && res.StatusCode == http.StatusTooManyRequests {
			seconds, err := strconv.Atoi(res.Header.Get("Retry-After"))
			if err != nil || seconds < 0 || seconds > 60 {
				t.Fatal("invalid operator MFA retry window")
			}
			return nil, time.Duration(seconds)*time.Second + 50*time.Millisecond
		}
		if res.StatusCode != want {
			t.Fatalf("%s returned HTTP %d, want %d", operation, res.StatusCode, want)
		}
		return result, 0
	}
	code := func(seed string) string {
		t.Helper()
		value, err := totp.GenerateCode(seed, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	login, _ := call("ops.auth.sign_in", "", "", map[string]string{"email": email, "password": password, "mfa_code": code(owner.TOTPSecret)}, http.StatusOK)
	var signedIn SignInOutput
	if json.Unmarshal(login, &signedIn.Body) != nil || signedIn.Body.Data.UserID != owner.UserID || signedIn.Body.Data.AccessToken == "" {
		t.Fatal("first operator did not receive a session")
	}
	token = signedIn.Body.Data.AccessToken.Value()
	mutate := func(operation, target string, proof, body any) {
		t.Helper()
		denied, _ := call(operation, target, "", body, http.StatusForbidden)
		if !bytes.Contains(denied, []byte("STEP_UP_REQUIRED")) {
			t.Fatalf("%s unexpectedly accepted an unverified mutation", operation)
		}
		device, err := factors.EnrollTOTPForUser(ctx, owner.UserID, email, operation)
		if err != nil {
			t.Fatal(err)
		}
		// Respect the actual per-operator MFA limit. A retry needs a code
		// for the new time step and must bind exactly the original request.
		for attempt := 0; ; attempt++ {
			_, delay := call("ops.auth.step_up", "", "", map[string]any{
				"operation": operation, "request": proof, "mfa_code": code(device.Secret.Value()),
			}, http.StatusOK)
			if delay == 0 {
				break
			}
			if attempt != 0 {
				t.Fatal("MFA retry was still limited after the indicated window")
			}
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		call(operation, target, "", body, http.StatusOK)
	}
	type fields = map[string]any
	settings := fields{"registration_mode": "open"}
	mutate("ops.settings.update", "", settings, settings)
	call("ops.settings.get", "", "", nil, http.StatusOK)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := plugin.Example()
	m, err := plugin.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(pub)
	install := pluginhost.Change{Action: "install", Manifest: raw, Signature: ed25519.Sign(priv, raw),
		PublicKey: pub, PublisherFingerprint: hex.EncodeToString(fingerprint[:]), TrustDigest: m.TrustDigest(),
		ClientID: "sample", ClientSecret: secret.New(rand.Text()), CallbackBase: "https://issuer.example.org/oidc/providers"}
	mutate("ops.plugins.change", "", install, install)
	listed, _ := call("ops.plugins.list", "", "", nil, http.StatusOK)
	if !bytes.Contains(listed, []byte(m.ID)) || bytes.Contains(listed, []byte(install.ClientSecret.Value())) {
		t.Fatal("missing installation or exposed credential")
	}
	var preview pluginListOutput
	if json.Unmarshal(listed, &preview.Body) != nil || len(preview.Body.Data) != 1 ||
		preview.Body.Data[0].RemovalImpact == nil || *preview.Body.Data[0].RemovalImpact != (pluginhost.RemovalImpact{}) {
		t.Fatal("a new installation did not report an empty removal impact")
	}
	permission := fields{"key": "invoice:review"}
	mutate("ops.permissions.create", "", permission, permission)
	call("ops.permissions.list", "", "", nil, http.StatusOK)
	delegate := fields{"user_id": "usr_delegate", "capabilities": []string{"ops:session"}}
	mutate("ops.operators.create", "", delegate, delegate)
	caps := []string{"ops:session", "ops:settings:read"}
	mutate("ops.operators.update", "usr_delegate", fields{"id": "usr_delegate", "capabilities": caps}, fields{"capabilities": caps})
	mutate("ops.operators.disable", "usr_delegate", fields{"id": "usr_delegate"}, nil)
	call("ops.operators.list", "", "", nil, http.StatusOK)
	for _, op := range []string{"ops.users.sign_out_all", "ops.users.require_password_reset", "ops.users.suspend"} {
		mutate(op, "usr_target", fields{"id": "usr_target"}, nil)
	}
	call("ops.applications.list", "", "", nil, http.StatusOK)
	manifest := []string{"auth.authz:check"}
	mutate("ops.applications.approve", "app_approved", fields{"application_id": "app_approved", "manifest_permissions": manifest}, fields{"manifest_permissions": manifest})
	mutate("ops.applications.reject", "app_rejected", fields{"application_id": "app_rejected"}, nil)
	mutate("ops.applications.suspend", "app_approved", fields{"application_id": "app_approved"}, nil)
	call("ops.audit.list", "", "", nil, http.StatusOK)
	call("ops.audit.export", "", "?format=jsonl", nil, http.StatusOK)
	call("ops.auth.sign_out", "", "", nil, http.StatusOK)
	call("ops.settings.get", "", "", nil, http.StatusUnauthorized)

	var complete bool
	if err := st.Pool.QueryRow(ctx, `
        SELECT (SELECT count(*) FROM operator_sessions)=1
            AND (SELECT NOT active FROM operators WHERE user_id='usr_delegate')
            AND (SELECT status='suspended' AND password_reset_required_at IS NOT NULL FROM users WHERE id='usr_target')
            AND (SELECT revoked_at IS NOT NULL FROM sessions WHERE id='ses_target')
            AND (SELECT review_status='rejected' FROM applications WHERE id='app_rejected')
            AND (SELECT status='suspended' FROM applications WHERE id='app_approved')`).Scan(&complete); err != nil || !complete {
		t.Fatalf("operator session count or final state was incorrect: %v", err)
	}
	for name := range specs {
		var count int
		if err := st.Pool.QueryRow(ctx, `
            SELECT count(*) FROM audit_logs WHERE action=$1 AND actor_id=$2
                AND plane='ops' AND outcome='success'`, name, owner.UserID).Scan(&count); err != nil || count == 0 {
			t.Errorf("no successful first-operator audit for %s: %v", name, err)
		}
	}
}
