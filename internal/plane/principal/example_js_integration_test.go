//go:build jssdk

package principal

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/pquerna/otp/totp"
)

func TestJavaScriptSDKBasicAuthenticationExample(t *testing.T) {
	ctx := t.Context()
	st, authz, _, spaceID, sessions, signer := newPrincipalFixture(t)
	password := rand.Text()
	hasher := security.DefaultPasswordHasher()
	hash, err := hasher.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, "UPDATE users SET password_hash=$1 WHERE id='usr_principal_actor'", hash); err != nil {
		t.Fatal(err)
	}
	var dataKey [32]byte
	rand.Read(dataKey[:])
	sessions.Factors = &factor.Service{Store: st, DataKey: secret.New(string(dataKey[:]))}
	const email = "principal-actor@example.test"
	device, err := sessions.Factors.BeginTOTP(ctx, "usr_principal_actor", email)
	if err != nil {
		t.Fatal(err)
	}
	api := &API{
		Accounts:      &account.Service{Store: st, Sessions: sessions, Authorization: authz, Passwords: hasher},
		Authorization: authz, Sessions: sessions, Signer: signer, Factors: sessions.Factors,
	}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("basic authentication", "1")))
	server := httptest.NewServer(route.Middleware(route.Principal, mux))
	t.Cleanup(server.Close)
	code, err := totp.GenerateCode(device.Secret.Value(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]string{
		"origin": server.URL, "spaceId": spaceID, "email": email, "password": password, "mfaCode": code,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "..", "examples", "basic-authentication.mjs"))
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	if err != nil || string(bytes.TrimSpace(output)) != `{"userId":"usr_principal_actor","signedOut":true}` {
		t.Fatalf("basic authentication did not complete with redacted output: %v", err)
	}
	var revoked, live int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE revoked_at IS NOT NULL),
	    count(*) FILTER (WHERE revoked_at IS NULL) FROM sessions WHERE user_id='usr_principal_actor'`).Scan(&revoked, &live); err != nil || revoked != 1 || live != 0 {
		t.Fatalf("session was not revoked: %v", err)
	}
}
