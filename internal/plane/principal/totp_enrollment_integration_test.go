package principal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/space"
	"github.com/pquerna/otp/totp"
)

func TestTOTPEnrollmentRequiresConfirmationBeforeSignIn(t *testing.T) {
	st, _, _, _, sessions, signer := newPrincipalFixture(t)
	settings := &space.Service{Store: st}
	open, requireEmail := "open", false
	if err := st.InTx(t.Context(), func(q *db.Queries) error {
		_, err := settings.UpdateTx(t.Context(), q, space.SettingsPatch{
			RegistrationMode: &open, RequireEmailVerification: &requireEmail,
		}, "usr_principal_actor")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	factors := &factor.Service{Store: st, DataKey: secret.New(strings.Repeat("d", 32)), StepUp: sessions, AccountName: "Example Workspace"}
	sessions.Factors = factors
	accounts := &account.Service{Store: st, Settings: settings, Sessions: sessions, Passwords: security.DefaultPasswordHasher()}
	api := &API{Accounts: accounts, Factors: factors, Sessions: sessions, Signer: signer}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("principal test", "1.0.0")))
	handler := route.Middleware(route.Principal, mux)

	request := func(method, path, token string, body any, status int, out any) {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, r)
		if result.Code != status {
			t.Fatalf("%s %s returned %d, want %d", method, path, result.Code, status)
		}
		if out != nil && json.Unmarshal(result.Body.Bytes(), out) != nil {
			t.Fatalf("%s %s returned an invalid response", method, path)
		}
	}
	const email, password = "enrollment@example.test", "a sufficiently long password"
	const setupPath, confirmPath = "/v1/me/factors/totp/setup", "/v1/me/factors/totp/confirm"
	var registered AuthOutput
	request(http.MethodPost, "/v1/auth/sign-up", "", map[string]string{"email": email, "password": password}, http.StatusOK, &registered.Body)
	if registered.Body.Data.Tokens == nil || registered.Body.Data.Tokens.AccessToken == "" {
		t.Fatal("public registration did not establish a session")
	}
	token := registered.Body.Data.Tokens.AccessToken
	name := map[string]string{"name": "phone"}
	request(http.MethodPost, setupPath, token, name, http.StatusForbidden, nil)
	request(http.MethodPost, "/v1/auth/step-up", token, map[string]any{
		"operation": "me.factors.create", "password": password, "request": map[string]string{"kind": "totp", "name": "phone"},
	}, http.StatusOK, nil)
	var setup TOTPEnrollmentOutput
	request(http.MethodPost, setupPath, token, name, http.StatusOK, &setup.Body)
	if setup.Body.Data.SetupID == "" || setup.Body.Data.Secret == "" || !setup.Body.Data.ExpiresAt.After(time.Now()) {
		t.Fatal("the authenticator setup did not return a usable key and expiry")
	}
	var listed FactorsOutput
	request(http.MethodGet, "/v1/me/factors", token, nil, http.StatusOK, &listed.Body)
	if len(listed.Body.Data) != 0 {
		t.Fatal("a pending setup appeared as an active sign-in factor")
	}

	signInWithPassword := func() account.AuthResult {
		t.Helper()
		var challenge SignInStartOutput
		request(http.MethodPost, "/v1/auth/sign-in", "", map[string]string{"email": email}, http.StatusOK, &challenge.Body)
		var result AuthOutput
		request(http.MethodPost, "/v1/auth/sign-in/"+challenge.Body.Data.AttemptID, "",
			map[string]string{"password": password}, http.StatusOK, &result.Body)
		return result.Body.Data
	}
	second := signInWithPassword()
	if second.Tokens == nil || second.Tokens.AccessToken == "" {
		t.Fatal("an unconfirmed setup blocked password sign-in")
	}
	at := time.Now().UTC()
	currentCodes := map[string]bool{}
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		code, err := totp.GenerateCode(setup.Body.Data.Secret, at.Add(offset))
		if err != nil {
			t.Fatal(err)
		}
		currentCodes[code] = true
	}
	wrongCode := "000000"
	for i := 1; currentCodes[wrongCode]; i++ {
		wrongCode = fmt.Sprintf("%06d", i)
	}
	code, err := totp.GenerateCode(setup.Body.Data.Secret, at)
	if err != nil {
		t.Fatal(err)
	}
	confirmation := map[string]string{"setup_id": setup.Body.Data.SetupID, "code": code}
	request(http.MethodPost, confirmPath, second.Tokens.AccessToken, confirmation, http.StatusNotFound, nil)
	request(http.MethodPost, confirmPath, token,
		map[string]string{"setup_id": setup.Body.Data.SetupID, "code": wrongCode}, http.StatusBadRequest, nil)
	request(http.MethodGet, "/v1/me/factors", token, nil, http.StatusOK, &listed.Body)
	if len(listed.Body.Data) != 0 {
		t.Fatal("a rejected code activated the authenticator")
	}
	for range 2 {
		var confirmed FactorCreateOutput
		request(http.MethodPost, confirmPath, token, confirmation, http.StatusOK, &confirmed.Body)
		if confirmed.Body.Data.FactorID != setup.Body.Data.SetupID || confirmed.Body.Data.Secret != "" {
			t.Fatal("confirmation did not return the same factor without its secret")
		}
	}
	request(http.MethodGet, "/v1/me/factors", token, nil, http.StatusOK, &listed.Body)
	if len(listed.Body.Data) != 1 || listed.Body.Data[0].ID != setup.Body.Data.SetupID {
		t.Fatal("the confirmed setup did not activate exactly one factor")
	}
	after := signInWithPassword()
	if after.NextStep != "totp" || after.Tokens != nil {
		t.Fatal("sign-in did not require the confirmed authenticator")
	}
	request(http.MethodPost, "/v1/auth/sign-in/"+after.AttemptID, "",
		map[string]string{"mfa_code": code}, http.StatusUnauthorized, nil)
}
