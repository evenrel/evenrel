package principal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/invitation"
	"github.com/evenrel/evenrel/internal/mail"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/space"
)

func TestVerifiedUserAcceptsInvitationThroughPrincipalHTTP(t *testing.T) {
	ctx := context.Background()
	st, authz, owner, spaceID, sessions, signer := newPrincipalFixture(t)
	const invitedUser = "usr_invited_http"
	const otherUser = "usr_other_http"
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO users (id, email, email_normalized, password_hash, status, email_verified_at)
		VALUES ($1, 'invitee@example.test', 'invitee@example.test', 'hash', 'active', now()),
		       ($2, 'other@example.test', 'other@example.test', 'hash', 'active', now())
	`, invitedUser, otherUser); err != nil {
		t.Fatal(err)
	}
	inviteService := &invitation.Service{Store: st}
	created, raw, err := inviteService.CreateForActor(ctx, "member", owner.ID, invitation.CreateInput{SpaceID: spaceID, Email: "Invitee@Example.Test"})
	if err != nil {
		t.Fatal(err)
	}
	otherTokens, err := sessions.Create(ctx, otherUser, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	invitedTokens, err := sessions.Create(ctx, invitedUser, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	api := &API{Authorization: authz, Sessions: sessions, Signer: signer, Invitations: inviteService}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("principal invitation test", "1.0.0")))
	handler := route.Middleware(route.Principal, mux)
	accept := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/v1/invitations/accept", strings.NewReader(`{"token":"`+raw+`"}`))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	legacy := httptest.NewRequest(http.MethodPost, "/v1/invitations/"+raw+"/accept", strings.NewReader(`{}`))
	legacy.Header.Set("Authorization", "Bearer "+invitedTokens.AccessToken)
	legacy.Header.Set("Content-Type", "application/json")
	legacyResponse := httptest.NewRecorder()
	handler.ServeHTTP(legacyResponse, legacy)
	if legacyResponse.Code != http.StatusNotFound {
		t.Fatalf("invitation token remains accepted in URL: status=%d", legacyResponse.Code)
	}
	wrong := accept(otherTokens.AccessToken)
	if wrong.Code != http.StatusBadRequest || !strings.Contains(wrong.Body.String(), "invalid_grant") {
		t.Fatalf("different verified email accepted invitation: status=%d body=%s", wrong.Code, wrong.Body.String())
	}
	response := accept(invitedTokens.AccessToken)
	if response.Code != http.StatusOK {
		t.Fatalf("verified user invitation acceptance: status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Data invitation.Acceptance `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.SpaceID != spaceID || !strings.HasPrefix(body.Data.MemberID, "mem_") || strings.Contains(response.Body.String(), raw) {
		t.Fatalf("unexpected invitation acceptance response: %s", response.Body.String())
	}
	var bindings, consumed, audits int
	if err := st.Pool.QueryRow(ctx, `
		SELECT count(*) FROM user_members
		WHERE user_id = $1 AND member_id = $2 AND status = 'active'
	`, invitedUser, body.Data.MemberID).Scan(&bindings); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM invitation_tokens WHERE id = $1 AND consumed_at IS NOT NULL`, created.ID).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'invitation.accept' AND actor_id = $1`, invitedUser).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if bindings != 1 || consumed != 1 || audits != 1 {
		t.Fatalf("acceptance state: bindings=%d consumed=%d audits=%d", bindings, consumed, audits)
	}
	if repeated := accept(invitedTokens.AccessToken); repeated.Code != http.StatusBadRequest {
		t.Fatalf("invitation was reusable: status=%d", repeated.Code)
	}
}

func TestVerifiedUserDiscoversAndAcceptsNewMemberInvitationByID(t *testing.T) {
	ctx := context.Background()
	st, authz, owner, spaceID, sessions, signer := newPrincipalFixture(t)
	const invitedUser, otherUser, unverifiedUser = "usr_pending_invite", "usr_other_invite", "usr_unverified_invite"
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO users (id, email, email_normalized, password_hash, status, email_verified_at, display_name)
		VALUES ($1, 'Invitee@Example.Test', 'invitee@example.test', 'hash', 'active', now(), 'Invited User'),
		       ($2, 'other@example.test', 'other@example.test', 'hash', 'active', now(), ''),
		       ($3, 'unverified@example.test', 'unverified@example.test', 'hash', 'active', NULL, '')
	`, invitedUser, otherUser, unverifiedUser); err != nil {
		t.Fatal(err)
	}
	invites := &invitation.Service{Store: st}
	create := func(email string) (invitation.Invitation, string) {
		t.Helper()
		inv, token, err := invites.CreateForActor(ctx, "member", owner.ID, invitation.CreateInput{SpaceID: spaceID, Email: email})
		if err != nil {
			t.Fatal(err)
		}
		return inv, token
	}
	pending, raw := create("Invitee@Example.Test")
	expired, _ := create("invitee@example.test")
	binding, _ := create("invitee@example.test")
	unverified, _ := create("unverified@example.test")
	if _, err := st.Pool.Exec(ctx, `UPDATE invitation_tokens SET expires_at = now() - interval '1 hour' WHERE id = $1`, expired.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE invitation_tokens SET member_id = $1 WHERE id = $2`, owner.ID, binding.ID); err != nil {
		t.Fatal(err)
	}
	tokenFor := func(userID string) string {
		t.Helper()
		tokens, err := sessions.Create(ctx, userID, nil, "test", 1)
		if err != nil {
			t.Fatal(err)
		}
		return tokens.AccessToken
	}
	inviteeToken, otherToken, unverifiedToken := tokenFor(invitedUser), tokenFor(otherUser), tokenFor(unverifiedUser)

	api := &API{Authorization: authz, Sessions: sessions, Signer: signer, Invitations: invites}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("principal pending invitations test", "1.0.0")))
	handler := route.Middleware(route.Principal, mux)
	send := func(method, path, token, body string, want int) string {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s: status=%d, want=%d, body=%s", method, path, response.Code, want, response.Body.String())
		}
		return response.Body.String()
	}
	const listPath, acceptPath = "/v1/me/invitations", "/v1/invitations/accept"
	send(http.MethodGet, listPath, "", "", http.StatusUnauthorized)
	for _, token := range []string{otherToken, unverifiedToken} {
		if body := send(http.MethodGet, listPath, token, "", http.StatusOK); strings.TrimSpace(body) != `{"data":[]}` {
			t.Fatalf("unrelated or unverified user received invitations: %s", body)
		}
	}
	var listed struct {
		Data []map[string]json.RawMessage `json:"data"`
	}
	body := send(http.MethodGet, listPath, inviteeToken, "", http.StatusOK)
	if err := json.Unmarshal([]byte(body), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Data) != 1 || len(listed.Data[0]) != 4 || string(listed.Data[0]["id"]) != fmt.Sprintf("%q", pending.ID) ||
		string(listed.Data[0]["space_id"]) != fmt.Sprintf("%q", spaceID) || string(listed.Data[0]["space_name"]) != `"Principal Test Space"` ||
		len(listed.Data[0]["expires_at"]) == 0 || strings.Contains(body, raw) {
		t.Fatalf("unexpected pending invitations: %s", body)
	}
	accept := func(token, id string, status int) string {
		t.Helper()
		return send(http.MethodPost, acceptPath, token, fmt.Sprintf(`{"invitation_id":%q}`, id), status)
	}
	accept("", pending.ID, http.StatusUnauthorized)
	send(http.MethodPost, acceptPath, inviteeToken, fmt.Sprintf(`{"token":%q,"invitation_id":%q}`, raw, pending.ID), http.StatusBadRequest)
	if body := accept(unverifiedToken, unverified.ID, http.StatusForbidden); !strings.Contains(body, `"code":"EMAIL_VERIFICATION_REQUIRED"`) {
		t.Fatalf("unverified acceptance returned %s", body)
	}
	for _, attempt := range []struct{ token, id string }{
		{otherToken, pending.ID}, {inviteeToken, expired.ID}, {inviteeToken, binding.ID},
	} {
		if body := accept(attempt.token, attempt.id, http.StatusBadRequest); !strings.Contains(body, `"code":"invalid_grant"`) {
			t.Fatalf("invalid invitation acceptance returned %s", body)
		}
	}

	var accepted struct {
		Data invitation.Acceptance `json:"data"`
	}
	if err := json.Unmarshal([]byte(accept(inviteeToken, pending.ID, http.StatusOK)), &accepted); err != nil {
		t.Fatal(err)
	}
	if accepted.Data.SpaceID != spaceID || !strings.HasPrefix(accepted.Data.MemberID, "mem_") {
		t.Fatalf("unexpected invited Member: %+v", accepted.Data)
	}
	accept(inviteeToken, pending.ID, http.StatusBadRequest)
	if body := send(http.MethodGet, listPath, inviteeToken, "", http.StatusOK); strings.TrimSpace(body) != `{"data":[]}` {
		t.Fatalf("consumed invitation remains discoverable: %s", body)
	}
	var name string
	var grants, roles, groups, audits int
	if err := st.Pool.QueryRow(ctx, `
		SELECT m.name,
		       (SELECT count(*) FROM authorization_grants WHERE grantee_member_id = m.id),
		       (SELECT count(*) FROM member_roles WHERE member_id = m.id),
		       (SELECT count(*) FROM group_members WHERE member_id = m.id),
		       (SELECT count(*) FROM audit_logs WHERE action = 'invitation.accept' AND actor_id = $1)
		FROM members m
		JOIN user_members um ON um.member_id = m.id AND um.status = 'active'
		WHERE um.user_id = $1 AND m.id = $2 AND m.type = 'human' AND m.binding_policy = 'single'
	`, invitedUser, accepted.Data.MemberID).Scan(&name, &grants, &roles, &groups, &audits); err != nil {
		t.Fatal(err)
	}
	if name != "Invited User" || grants != 0 || roles != 0 || groups != 0 || audits != 1 {
		t.Fatalf("unexpected Member state: name=%q grants=%d roles=%d groups=%d audits=%d", name, grants, roles, groups, audits)
	}
}

type invitationMailSender struct{ body chan string }

func (s *invitationMailSender) Send(_ context.Context, _, _, body string) error {
	s.body <- body
	return nil
}

func TestInvitationSignUpRequiresVerifiedRegistrationAndLeavesMembershipPending(t *testing.T) {
	ctx := t.Context()
	st, authz, owner, spaceID, sessions, signer := newPrincipalFixture(t)
	if _, err := st.Pool.Exec(ctx, `UPDATE instance_settings SET registration_mode = 'invite_only', require_email_verification = true`); err != nil {
		t.Fatal(err)
	}
	mailer, err := mail.New(secret.New(strings.Repeat("d", 32)), st.Jobs, &invitationMailSender{body: make(chan string, 1)})
	if err != nil {
		t.Fatal(err)
	}
	accounts := &account.Service{Store: st, Passwords: security.DefaultPasswordHasher(), Settings: &space.Service{Store: st}, Mailer: mailer, Sessions: sessions, Authorization: authz}
	invites := &invitation.Service{Store: st, Accounts: accounts}
	accounts.Invitations = invites
	const email = "invited-registration@example.test"
	created, raw, err := invites.CreateForActor(ctx, "member", owner.ID, invitation.CreateInput{SpaceID: spaceID, Email: email})
	if err != nil {
		t.Fatal(err)
	}
	api := &API{Accounts: accounts, Authorization: authz, Sessions: sessions, Signer: signer, Invitations: invites}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("principal invitation signup test", "1.0.0")))
	handler := route.Middleware(route.Principal, mux)
	send := func(path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want || strings.Contains(res.Body.String(), raw) {
			t.Fatalf("%s returned HTTP %d, want %d without invitation credentials", path, res.Code, want)
		}
		return res
	}
	const invitedPath = "/v1/auth/sign-up/invitation"
	send("/v1/auth/sign-up", `{"email":"invited-registration@example.test","password":"a sufficiently long password"}`, http.StatusForbidden)
	send(invitedPath, `{"email":"invited-registration@example.test","password":"a sufficiently long password","invitation_token":""}`, http.StatusBadRequest)
	send(invitedPath, fmt.Sprintf(`{"email":"other@example.test","password":"a sufficiently long password","invitation_token":%q}`, raw), http.StatusBadRequest)
	input := fmt.Sprintf(`{"email":%q,"password":"a sufficiently long password","invitation_token":%q}`, email, raw)
	if _, err := st.Pool.Exec(ctx, `UPDATE instance_settings SET require_email_verification = false`); err != nil {
		t.Fatal(err)
	}
	send(invitedPath, input, http.StatusForbidden)
	if _, err := st.Pool.Exec(ctx, `UPDATE instance_settings SET require_email_verification = true`); err != nil {
		t.Fatal(err)
	}
	res := send(invitedPath, input, http.StatusOK)
	var signedUp struct {
		Data account.AuthResult `json:"data"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &signedUp); err != nil || signedUp.Data.User.Status != "pending" ||
		signedUp.Data.User.EmailVerified || signedUp.Data.Tokens != nil {
		t.Fatal("invited sign-up did not return an unverified User without a session")
	}
	var stillPending, linked bool
	if err := st.Pool.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM invitation_tokens WHERE id=$1 AND consumed_at IS NULL),
		EXISTS (SELECT 1 FROM user_members um JOIN members m ON m.id=um.member_id WHERE um.user_id=$2 AND m.space_id=$3)`,
		created.ID, signedUp.Data.User.ID, spaceID).Scan(&stillPending, &linked); err != nil || !stillPending || linked {
		t.Fatal("sign-up consumed the invitation or linked the invited Member")
	}
}

func TestNewUserInvitationRegistrationAndVerificationThroughPrincipalHTTP(t *testing.T) {
	ctx := context.Background()
	st, authz, owner, spaceID, sessions, signer := newPrincipalFixture(t)
	if _, err := st.Pool.Exec(ctx, `UPDATE instance_settings SET registration_mode = 'invite_only'`); err != nil {
		t.Fatal(err)
	}
	sender := &invitationMailSender{body: make(chan string, 1)}
	mailer, err := mail.New(secret.New(strings.Repeat("d", 32)), st.Jobs, sender)
	if err != nil {
		t.Fatal(err)
	}
	accounts := &account.Service{Store: st, Passwords: security.DefaultPasswordHasher(), Settings: &space.Service{Store: st}, Mailer: mailer, Sessions: sessions, Authorization: authz}
	invites := &invitation.Service{Store: st, Accounts: accounts}
	accounts.Invitations = invites
	created, raw, err := invites.CreateForActor(ctx, "member", owner.ID, invitation.CreateInput{SpaceID: spaceID, Email: "new@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	api := &API{Accounts: accounts, Authorization: authz, Sessions: sessions, Signer: signer, Invitations: invites}
	mux := http.NewServeMux()
	api.Register(humago.New(mux, route.HumaConfig("principal invitation registration test", "1.0.0")))
	handler := route.Middleware(route.Principal, mux)
	request := httptest.NewRequest(http.MethodPost, "/v1/invitations/accept", strings.NewReader(fmt.Sprintf(`{"token":%q,"email":"NEW@example.test","password":"a sufficiently long password"}`, raw)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"pending_verification":true`) || strings.Contains(response.Body.String(), raw) || strings.Contains(response.Body.String(), spaceID) {
		t.Fatalf("invited registration: status=%d body=%s", response.Code, response.Body.String())
	}
	var userID, status string
	if err := st.Pool.QueryRow(ctx, `SELECT id, status FROM users WHERE email_normalized = 'new@example.test'`).Scan(&userID, &status); err != nil || status != "pending" {
		t.Fatalf("pending invited account: user=%q status=%q error=%v", userID, status, err)
	}
	var jobArgs []byte
	if err := st.Pool.QueryRow(ctx, `SELECT args FROM river_job WHERE kind = 'email_delivery'`).Scan(&jobArgs); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Ciphertext []byte `json:"ciphertext"`
	}
	if err := json.Unmarshal(jobArgs, &payload); err != nil {
		t.Fatal(err)
	}
	if err := mailer.DeliverEmail(ctx, payload.Ciphertext); err != nil {
		t.Fatal(err)
	}
	var verification string
	select {
	case body := <-sender.body:
		verification = strings.TrimSpace(strings.TrimPrefix(body, "Enter this verification token in EvenRel: "))
	case <-time.After(time.Second):
		t.Fatal("verification mail was not delivered")
	}
	if !strings.HasPrefix(verification, "ev_") {
		t.Fatal("verification mail did not contain a valid token")
	}
	verifyRequest := httptest.NewRequest(http.MethodPost, "/v1/auth/email/verify", strings.NewReader(fmt.Sprintf(`{"token":%q}`, verification)))
	verifyRequest.Header.Set("Content-Type", "application/json")
	verifyResponse := httptest.NewRecorder()
	handler.ServeHTTP(verifyResponse, verifyRequest)
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("verify invited email: status=%d body=%s", verifyResponse.Code, verifyResponse.Body.String())
	}
	var memberID string
	if err := st.Pool.QueryRow(ctx, `SELECT m.id FROM members m JOIN user_members um ON um.member_id = m.id WHERE um.user_id = $1 AND m.space_id = $2 AND um.status = 'active'`, userID, spaceID).Scan(&memberID); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(memberID, "mem_") {
		t.Fatalf("invited member ID = %q", memberID)
	}
	var consumed, pending, audits int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM invitation_tokens WHERE id = $1 AND consumed_at IS NOT NULL`, created.ID).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM pending_invitation_registrations WHERE user_id = $1`, userID).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'invitation.accept' AND actor_id = $1`, userID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if consumed != 1 || pending != 0 || audits != 1 {
		t.Fatalf("invited acceptance state: consumed=%d pending=%d audits=%d", consumed, pending, audits)
	}
	loggedIn, err := accounts.Login(ctx, account.LoginInput{Email: "new@example.test", Password: "a sufficiently long password"})
	if err != nil || loggedIn.Tokens == nil {
		t.Fatalf("invited user login = %+v, %v", loggedIn, err)
	}
	claims, err := signer.Verify(loggedIn.Tokens.AccessToken, time.Now().UTC(), security.DefaultApplicationAudience)
	if err != nil || claims.MemberID != memberID || claims.SpaceID != spaceID {
		t.Fatalf("invited user signed into wrong member: claims=%+v error=%v", claims, err)
	}
}
