package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

func workspaceBootstrapRP(t *testing.T, verifyEmail bool, additionalLimit int) *humanRP {
	t.Helper()
	return newHumanRPWithBootstrapPolicy(t, false, nil, "https://rp.example.test/callback", application.WorkspaceBootstrapPolicy{
		ApplicationID: "app_human_rp", OwnerPermissions: []string{"test.workspace:read"},
		VerifyEmail: verifyEmail, AdditionalLimit: additionalLimit,
	})
}

type workspaceBootstrapReply struct {
	application.WorkspaceBootstrapResult
	OAuthError  string `json:"error"`
	AccessToken string `json:"access_token"`
	status      int
	setCookie   bool
}

func (rp *humanRP) postWorkspaceBootstrap(ctx context.Context, password string, form url.Values) (workspaceBootstrapReply, error) {
	var reply workspaceBootstrapReply
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rp.host.URL+route.OIDCWorkspaceBootstrapPath, strings.NewReader(form.Encode()))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(rp.config.ClientID), url.QueryEscape(password))
	response, err := rp.host.Client().Do(req)
	if err != nil {
		return reply, err
	}
	defer func() { _ = response.Body.Close() }()
	reply.status, reply.setCookie = response.StatusCode, len(response.Header.Values("Set-Cookie")) != 0
	err = json.NewDecoder(response.Body).Decode(&reply)
	return reply, err
}

func (rp *humanRP) bootstrap(t *testing.T, password string, form url.Values, status int, oauthError string) workspaceBootstrapReply {
	t.Helper()
	reply, err := rp.postWorkspaceBootstrap(t.Context(), password, form)
	if err != nil || reply.status != status || reply.OAuthError != oauthError || reply.setCookie || reply.AccessToken != "" {
		t.Fatalf("nonconforming workspace bootstrap response: status=%d error=%s request_error=%v", reply.status, reply.OAuthError, err)
	}
	return reply
}

func (rp *humanRP) workspaceAccessToken(t *testing.T, scopes ...string) string {
	t.Helper()
	code, verifier := rp.authorize(t, scopes...)
	ctx := oidc.ClientContext(t.Context(), rp.host.Client())
	token, err := rp.config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil || token.AccessToken == "" {
		t.Fatal("exchange the workspace authorization")
	}
	return token.AccessToken
}

func TestWorkspaceBootstrapExtensionsDisabledByDefault(t *testing.T) {
	rp := workspaceBootstrapRP(t, false, 0)
	access := rp.workspaceAccessToken(t, "openid", "email", application.WorkspaceBootstrapScope)
	form := url.Values{"access_token": {access}}
	first := rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusOK, "")
	if retry := rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusOK, ""); first.SpaceID == "" || first.MemberID == "" || first.WorkspaceKey != "" || first.SpaceName != "" || retry != first {
		t.Fatal("unkeyed workspace bootstrap did not preserve its default receipt")
	}
	form.Set("workspace_key", strings.Repeat("a", 32))
	rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusForbidden, "access_denied")
	rp.bootstrap(t, rp.config.ClientSecret, url.Values{"verification_token": {"ev_" + strings.Repeat("A", 43)}}, http.StatusForbidden, "access_denied")
}

func TestWorkspaceBootstrapNamesOnlyNewSpaces(t *testing.T) {
	rp := workspaceBootstrapRP(t, true, 1)
	const creatorName = "Space Creator"
	profileRequest, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, rp.host.URL+"/v1/me",
		strings.NewReader(fmt.Sprintf(`{"name":%q}`, creatorName)))
	if err != nil {
		t.Fatal(err)
	}
	profileRequest.Header.Set("Content-Type", "application/json")
	profileRequest.Header.Set("Authorization", "Bearer "+rp.session.AccessToken)
	profileResponse, err := rp.host.Client().Do(profileRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = profileResponse.Body.Close() }()
	if profileResponse.StatusCode != http.StatusOK {
		t.Fatalf("update creator profile: status=%d", profileResponse.StatusCode)
	}
	access := rp.workspaceAccessToken(t, "openid", "email", application.WorkspaceBootstrapScope)
	for _, form := range []url.Values{
		{"access_token": {access}, "space_name": {"  "}},
		{"access_token": {access}, "space_name": {strings.Repeat("a", 129)}},
		{"access_token": {access}, "space_name": {"Name\x00"}},
		{"access_token": {access}, "space_name": {"Name\xff"}},
		{"access_token": {access}, "space_name": {"First", "Second"}},
		{"access_token": {access}, "space_name": {"Name"}, "unexpected": {"value"}},
		{"verification_token": {"ev_" + strings.Repeat("A", 43)}, "space_name": {"Name"}},
	} {
		rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusBadRequest, "invalid_request")
	}
	for _, input := range []struct {
		name string
		key  string
	}{
		{name: "My Space"},
		{name: "Project Space", key: strings.Repeat("a", 32)},
	} {
		form := url.Values{"access_token": {access}, "space_name": {" " + input.name + " "}}
		if input.key != "" {
			form.Set("workspace_key", input.key)
		}
		created := rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusOK, "")
		if created.SpaceID == "" || created.MemberID == "" || created.WorkspaceKey != input.key || created.SpaceName != input.name {
			t.Fatal("the named Space did not return its receipt")
		}
		form.Set("space_name", "Changed name")
		if retry := rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusOK, ""); retry != created {
			t.Fatal("changing the name unexpectedly changed the receipt")
		}
		space, err := rp.st.Queries().GetSpace(t.Context(), db.GetSpaceParams{ID: created.SpaceID})
		if err != nil || space.Name != input.name {
			t.Fatalf("named Space has name %q, want %q: %v", space.Name, input.name, err)
		}
		member, err := rp.st.Queries().GetMemberInSpace(t.Context(), db.GetMemberInSpaceParams{ID: created.MemberID, SpaceID: created.SpaceID})
		if err != nil || member.Name != creatorName {
			t.Fatalf("creator Member has name %q, want %q: %v", member.Name, creatorName, err)
		}
	}
}

func TestWorkspaceBootstrapOwnerGrantIsBoundToTheExistingWorkspace(t *testing.T) {
	rp := workspaceBootstrapRP(t, false, 1)
	access := rp.workspaceAccessToken(t, "openid", "email", application.WorkspaceBootstrapScope)
	form := url.Values{"access_token": {access}}
	owner := rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusOK, "").WorkspaceBootstrapResult
	form.Set("workspace_key", strings.Repeat("a", 32))
	other := rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusOK, "").WorkspaceBootstrapResult
	const permission = "test.receipts:read"
	if _, err := rp.st.Pool.Exec(t.Context(), `INSERT INTO permissions (id,key,description,principal_kinds,delegable)
		VALUES ('prm_test_receipts_read',$1,'Read test receipts','["human"]',true)`, permission); err != nil {
		t.Fatal(err)
	}
	policy := application.WorkspaceBootstrapPolicy{ApplicationID: "app_human_rp", OwnerPermissions: []string{permission}}
	grant := func(target application.WorkspaceBootstrapResult, key string) (string, error) {
		return application.GrantBootstrapOwnerPermissions(t.Context(), rp.st, policy, target, []string{key})
	}
	authority := &authorization.Service{Store: rp.st}
	check := func(target application.WorkspaceBootstrapResult, allowed bool) {
		t.Helper()
		decision, _, err := authority.Check(t.Context(), authorization.CheckRequest{
			MemberID: target.MemberID, Permission: permission, ResourceSpace: target.SpaceID,
		})
		if err != nil || (decision.Effect == engine.Allow) != allowed {
			t.Fatalf("workspace decision = %s, error = %v, expected allow = %t", decision.Effect, err, allowed)
		}
	}
	check(owner, false)
	mismatched := owner
	mismatched.SpaceID, mismatched.MemberID = other.SpaceID, other.MemberID
	if _, err := grant(mismatched, permission); err == nil {
		t.Fatal("accepted a different workspace without its corresponding receipt key")
	}
	if _, err := grant(owner, "test.workspace:read"); err == nil {
		t.Fatal("accepted a permission outside the configured policy")
	}
	id, err := grant(owner, permission)
	if err != nil || id == "" {
		t.Fatalf("grant owner permission: %v", err)
	}
	if replay, err := grant(owner, permission); err != nil || replay != id {
		t.Fatalf("grant replay changed the result: %s, %v", replay, err)
	}
	check(owner, true)
	check(other, false)
	if err := rp.st.Queries().RevokeGrant(t.Context(), db.RevokeGrantParams{ID: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := grant(owner, permission); err == nil {
		t.Fatal("a grant replay restored revoked permissions")
	}
	check(owner, false)
}

func TestWorkspaceBootstrapVerificationIsAtomicAndOneUse(t *testing.T) {
	rp := workspaceBootstrapRP(t, true, 1)
	const userID = "usr_workspace_pending"
	if _, err := rp.st.Pool.Exec(t.Context(), `INSERT INTO users (id,email,email_normalized,password_hash,status)
		VALUES ($1,'pending-workspace@example.test','pending-workspace@example.test','unused','pending')`, userID); err != nil {
		t.Fatal(err)
	}
	verificationToken, err := rp.accounts.CreateEmailVerification(t.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"verification_token": {verificationToken}}
	rp.bootstrap(t, "invalid-client-password", form, http.StatusUnauthorized, "invalid_client")
	form.Set("workspace_key", strings.Repeat("a", 32))
	rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusBadRequest, "invalid_request")
	form.Del("workspace_key")

	owner, err := pgx.Connect(t.Context(), rp.database.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	if _, err := owner.Exec(t.Context(), `ALTER TABLE oidc_workspace_bootstraps ADD CONSTRAINT test_workspace_bootstrap_failure CHECK (false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusServiceUnavailable, "temporarily_unavailable")
	user, err := rp.st.Queries().GetUserByID(t.Context(), db.GetUserByIDParams{ID: userID})
	if err != nil || user.Status != "pending" || user.EmailVerifiedAt.Valid {
		t.Fatal("failed workspace creation committed email verification")
	}
	if _, err := owner.Exec(t.Context(), `ALTER TABLE oidc_workspace_bootstraps DROP CONSTRAINT test_workspace_bootstrap_failure`); err != nil {
		t.Fatal(err)
	}

	verified := rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusOK, "")
	if verified.UserID != userID || verified.SpaceID == "" || verified.MemberID == "" || verified.WorkspaceKey != "" {
		t.Fatal("verification did not return the default workspace receipt")
	}
	rp.bootstrap(t, rp.config.ClientSecret, form, http.StatusBadRequest, "invalid_grant")
	verifiedRP := *rp
	verifiedRP.session, err = rp.sessions.Create(t.Context(), userID, nil, "workspace-test-session", 1)
	if err != nil {
		t.Fatal(err)
	}
	access := verifiedRP.workspaceAccessToken(t, "openid", "email", application.WorkspaceBootstrapScope)
	if recovered := rp.bootstrap(t, rp.config.ClientSecret, url.Values{"access_token": {access}}, http.StatusOK, ""); recovered != verified {
		t.Fatal("OIDC retry did not recover the workspace receipt created during verification")
	}
	named := verified
	named.SpaceName = "Personal"
	if recovered := rp.bootstrap(t, rp.config.ClientSecret, url.Values{"access_token": {access}, "space_name": {"Changed name"}}, http.StatusOK, ""); recovered != named {
		t.Fatal("a name supplied on replay changed the verification receipt")
	}
	space, err := rp.st.Queries().GetSpace(t.Context(), db.GetSpaceParams{ID: verified.SpaceID})
	if err != nil || space.Name != "Personal" {
		t.Fatalf("verification Space did not retain its original name: name=%q error=%v", space.Name, err)
	}
	key := strings.Repeat("b", 32)
	first := rp.bootstrap(t, rp.config.ClientSecret, url.Values{"access_token": {access}, "workspace_key": {key}}, http.StatusOK, "")
	otherAccess := rp.workspaceAccessToken(t, "openid", "email", application.WorkspaceBootstrapScope)
	other := rp.bootstrap(t, rp.config.ClientSecret, url.Values{"access_token": {otherAccess}, "workspace_key": {key}}, http.StatusOK, "")
	if first.UserID != userID || first.SpaceID == verified.SpaceID || first.UserID == other.UserID ||
		first.SpaceID == other.SpaceID || first.MemberID == other.MemberID {
		t.Fatal("a reused key did not retain independent workspace ownership per user")
	}
}

func TestWorkspaceBootstrapKeyedReceiptsRespectLiveScopeAndCapacity(t *testing.T) {
	rp := workspaceBootstrapRP(t, false, 2)
	makeForm := func(access, key string) url.Values {
		return url.Values{"access_token": {access}, "workspace_key": {key}}
	}
	withoutConsent := rp.workspaceAccessToken(t, "openid", "email")
	rp.bootstrap(t, rp.config.ClientSecret, makeForm(withoutConsent, strings.Repeat("a", 32)), http.StatusForbidden, "access_denied")
	access := rp.workspaceAccessToken(t, "openid", "email", application.WorkspaceBootstrapScope)
	rp.bootstrap(t, rp.config.ClientSecret, makeForm(access, strings.Repeat("A", 32)), http.StatusBadRequest, "invalid_request")

	type outcome struct {
		key   string
		reply workspaceBootstrapReply
		err   error
	}
	const attempts = 5
	results := make(chan outcome, attempts)
	for i := range attempts {
		go func() {
			key := fmt.Sprintf("%032x", i)
			reply, err := rp.postWorkspaceBootstrap(t.Context(), rp.config.ClientSecret, makeForm(access, key))
			results <- outcome{key, reply, err}
		}()
	}
	var accepted []outcome
	var rejectedKey string
	for range attempts {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		switch {
		case result.reply.status == http.StatusOK && result.reply.WorkspaceKey == result.key:
			accepted = append(accepted, result)
		case result.reply.status == http.StatusForbidden && result.reply.OAuthError == "access_denied":
			rejectedKey = result.key
		default:
			t.Fatalf("unexpected workspace status %d (%s)", result.reply.status, result.reply.OAuthError)
		}
	}
	if len(accepted) != 2 || rejectedKey == "" || accepted[0].reply.SpaceID == accepted[1].reply.SpaceID || accepted[0].reply.MemberID == accepted[1].reply.MemberID {
		t.Fatal("concurrent requests did not allocate exactly the bounded number of distinct workspaces")
	}
	for _, result := range accepted {
		if retry := rp.bootstrap(t, rp.config.ClientSecret, makeForm(access, result.key), http.StatusOK, ""); retry != result.reply {
			t.Fatal("an exact replay at capacity changed its receipt")
		}
	}
	if _, err := rp.st.Pool.Exec(t.Context(), `UPDATE application_installations SET status='suspended' WHERE space_id=$1`, accepted[0].reply.SpaceID); err != nil {
		t.Fatal(err)
	}
	rp.bootstrap(t, rp.config.ClientSecret, makeForm(access, accepted[0].key), http.StatusForbidden, "access_denied")
	rp.bootstrap(t, rp.config.ClientSecret, makeForm(access, rejectedKey), http.StatusForbidden, "access_denied")
	rp.bootstrap(t, rp.config.ClientSecret, makeForm(access, accepted[1].key), http.StatusOK, "")
	if err := rp.sessions.Revoke(t.Context(), rp.session.SessionID); err != nil {
		t.Fatal(err)
	}
	rp.bootstrap(t, rp.config.ClientSecret, makeForm(access, accepted[1].key), http.StatusUnauthorized, "invalid_token")
}
