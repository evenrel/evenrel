package principal

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/security"
)

func TestPublicManifestUpdateHTTPPreservesApprovedVersionAndChecksPublisher(t *testing.T) {
	ctx := context.Background()
	st, _, apps, ownerID, spaceID, sessions, handler, appID := installationFixture(t, []string{"auth.authz:check"})
	if _, err := st.Pool.Exec(ctx, `UPDATE applications SET visibility = 'public', review_status = 'approved' WHERE id = $1`, appID); err != nil {
		t.Fatal(err)
	}
	token := manifestToken(t, sessions, ownerID)
	response := patchApplication(t, handler, appID, token, `{"manifest_permissions":["auth.authz:check","auth.tokens:introspect"]}`)
	var result struct {
		Data application.PublishedApplication `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
		result.Data.ReviewStatus != "approved" || !slices.Equal(result.Data.ManifestPermissions, []string{"auth.authz:check"}) || len(result.Data.PendingManifestPermissions) != 2 {
		t.Fatalf("public pending manifest response status=%d", response.Code)
	}
	created, _, err := (&agent.Service{Store: st}).Create(ctx, agent.CreateInput{
		OwnerMemberID: ownerID, Name: "Public manifest manager", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	seedTestInlineGrant(t, st, spaceID, ownerID, created.ID, "auth.applications:manage")
	access, err := sessions.CreateAgentAccess(ctx, created.ID, spaceID, security.DefaultApplicationAudience)
	if err != nil {
		t.Fatal(err)
	}
	if got := patchApplication(t, handler, appID, access.AccessToken, `{"manifest_permissions":["auth.authz:check","auth.audit:write"]}`); got.Code != http.StatusOK {
		t.Fatalf("Agent could not submit a public manifest: status=%d", got.Code)
	}
	if _, err := st.Pool.Exec(ctx, `CREATE FUNCTION reject_public_manifest_submit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action = 'application.update' THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END; $$;
		CREATE TRIGGER reject_public_manifest_submit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_public_manifest_submit()`); err != nil {
		t.Fatal(err)
	}
	if got := patchApplication(t, handler, appID, token, `{"name":"Must roll back","manifest_permissions":["auth.tokens:introspect"]}`); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("public manifest saved without durable audit: status=%d", got.Code)
	}
	listed, err := apps.ListPublished(ctx, ownerID, spaceID)
	if err != nil || len(listed) != 1 || listed[0].Name != "Billing" || !slices.Equal(listed[0].PendingManifestPermissions, []string{"auth.audit:write", "auth.authz:check"}) {
		t.Fatal("failed public update changed effective or pending metadata")
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE authorization_grants SET revoked_at = now()
		WHERE grantee_member_id = $1 AND permission_keys @> '["auth.applications:manage"]'::jsonb`, ownerID); err != nil {
		t.Fatal(err)
	}
	if got := patchApplication(t, handler, appID, access.AccessToken, `{"name":"Outside owner envelope"}`); got.Code != http.StatusForbidden || !strings.Contains(got.Body.String(), "OWNER_ENVELOPE_EXCLUDED") {
		t.Fatalf("Agent public update bypassed its owner's authority: status=%d", got.Code)
	}
	if got := patchApplication(t, handler, appID, token, `{"name":"Outside publisher authority"}`); got.Code != http.StatusForbidden {
		t.Fatalf("human public update bypassed publisher authority: status=%d", got.Code)
	}
}

func TestInstallationManifestReviewHTTPBindsApprovalToPublishedPermissions(t *testing.T) {
	ctx := context.Background()
	f := newApplicationListsFixture(t, "human")
	server := httptest.NewServer(f.handler)
	defer server.Close()
	request := func(method, suffix string, want int, matches ...string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, server.URL+"/v1/spaces/"+f.spaceID+"/installations"+suffix, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+f.token)
		for _, match := range matches {
			req.Header.Add("If-Match", match)
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("%s %s got status=%d, want=%d, error=%v", method, suffix, res.StatusCode, want, err)
		}
		return string(body)
	}
	tag := regexp.MustCompile(`^"[0-9a-f]{64}"$`)
	review := func(expected ...string) application.InstallationReview {
		t.Helper()
		body := request(http.MethodGet, "", http.StatusOK)
		var result struct {
			Data []application.InstallationReview `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &result); err != nil || len(result.Data) != 1 ||
			strings.Contains(body, "pending_manifest") || strings.Contains(body, "auth.audit:write") {
			t.Fatalf("installation list malformed or disclosed a pending proposal: %v", err)
		}
		item := result.Data[0]
		if item.ID != f.installationID || item.ApprovablePermissions == nil ||
			!slices.Equal(item.ApprovablePermissions, expected) || !tag.MatchString(item.ManifestETag) {
			t.Fatalf("unexpected review for %s, delta=%v", item.ID, item.ApprovablePermissions)
		}
		return item
	}
	initial := review()
	if initial.ResumeETag != "" {
		t.Fatal("active installation advertised a resume validator")
	}
	lifecycle := "/" + f.installationID + "/"
	request(http.MethodPost, lifecycle+"suspend", http.StatusOK)
	suspended := review()
	if suspended.ResumeETag != suspended.ManifestETag || suspended.ManifestETag == initial.ManifestETag {
		t.Fatal("suspension did not issue a state-bound resume validator")
	}
	if got := patchApplication(t, f.handler, f.appID, f.token, `{"manifest_permissions":["auth.authz:check","auth.tokens:introspect"]}`); got.Code != http.StatusOK {
		t.Fatalf("private expansion status=%d", got.Code)
	}
	revised := review("auth.tokens:introspect")
	resume := lifecycle + "resume"
	for _, matches := range [][]string{
		{initial.ManifestETag}, {suspended.ResumeETag}, {""}, {"*"}, {"W/" + revised.ResumeETag},
		{strings.Trim(revised.ResumeETag, `"`)}, {revised.ResumeETag + ", " + suspended.ResumeETag},
		{revised.ResumeETag, revised.ResumeETag}, {"", revised.ResumeETag},
	} {
		if body := request(http.MethodPost, resume, http.StatusPreconditionFailed, matches...); !strings.Contains(body, "PRECONDITION_FAILED") {
			t.Fatal("stale or malformed resume did not return the expected error code")
		}
	}
	if item := review("auth.tokens:introspect"); item.Status != "suspended" || item.ResumeETag != revised.ManifestETag {
		t.Fatal("an invalid resume changed installation state")
	}
	request(http.MethodPost, resume, http.StatusOK, revised.ResumeETag)
	request(http.MethodPost, resume, http.StatusPreconditionFailed, revised.ResumeETag)
	expanded := review("auth.tokens:introspect")
	if expanded.ResumeETag != "" || expanded.Status != "active" {
		t.Fatal("resumed installation still advertised a resume validator")
	}
	if decision, _, err := f.authz.Check(ctx, authorization.CheckRequest{
		MemberID: expanded.MemberID, Permission: "auth.tokens:introspect", ResourceSpace: f.spaceID,
	}); err != nil || decision.Effect != engine.Deny {
		t.Fatal("resume granted unapproved published permissions")
	}
	if initial.ManifestETag == expanded.ManifestETag || !slices.Equal(expanded.ApprovedPermissions, []string{"auth.authz:check"}) {
		t.Fatal("expansion did not invalidate review or prematurely granted authority")
	}
	if _, err := f.store.Pool.Exec(ctx, `UPDATE applications SET visibility = 'public', review_status = 'approved' WHERE id = $1`, f.appID); err != nil {
		t.Fatal(err)
	}
	if got := patchApplication(t, f.handler, f.appID, f.token, `{"manifest_permissions":["auth.audit:write","auth.authz:check"]}`); got.Code != http.StatusOK {
		t.Fatalf("pending public proposal status=%d", got.Code)
	}
	if review("auth.tokens:introspect").ManifestETag != expanded.ManifestETag {
		t.Fatal("an unpublished proposal affected the customer ETag")
	}
	endpoint := "/" + f.installationID + "/approvals"
	for _, matches := range [][]string{
		{initial.ManifestETag}, {""}, {"*"}, {"W/" + expanded.ManifestETag},
		{strings.Trim(expanded.ManifestETag, `"`)}, {expanded.ManifestETag + ", " + initial.ManifestETag},
		{expanded.ManifestETag, initial.ManifestETag}, {"", expanded.ManifestETag},
	} {
		if body := request(http.MethodPut, endpoint, http.StatusPreconditionFailed, matches...); !strings.Contains(body, "PRECONDITION_FAILED") {
			t.Fatal("stale or malformed approval did not return the expected error code")
		}
	}
	if _, err := f.store.Pool.Exec(ctx, `UPDATE applications SET status = 'suspended' WHERE id = $1`, f.appID); err != nil {
		t.Fatal(err)
	}
	review()
	request(http.MethodPut, endpoint, http.StatusConflict, expanded.ManifestETag)
	if _, err := f.store.Pool.Exec(ctx, `UPDATE applications SET status = 'active' WHERE id = $1`, f.appID); err != nil {
		t.Fatal(err)
	}
	if review("auth.tokens:introspect").ManifestETag != expanded.ManifestETag {
		t.Fatal("a rejected conditional approval mutated effective permissions")
	}
	request(http.MethodPut, endpoint, http.StatusOK, expanded.ManifestETag)
	approved := review()
	if approved.ManifestETag == expanded.ManifestETag ||
		!slices.Equal(approved.ApprovedPermissions, []string{"auth.authz:check", "auth.tokens:introspect"}) {
		t.Fatal("approval did not apply only the published permissions or invalidate the previous review")
	}
	request(http.MethodPut, endpoint, http.StatusPreconditionFailed, expanded.ManifestETag)
	request(http.MethodPut, endpoint, http.StatusOK, approved.ManifestETag)
	request(http.MethodPut, endpoint, http.StatusOK)
	var count int
	if err := f.store.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='application.installation.resume' AND application_id=$1`, f.appID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("conditional resumes produced %d success audits, error=%v", count, err)
	}
	if err := f.store.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='application.installation.approve' AND application_id=$1`, f.appID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("conditional approvals produced %d success audits, error=%v", count, err)
	}
}

func TestInstallationManifestApprovalRechecksVersionAfterPublisherLock(t *testing.T) {
	f := newApplicationListsFixture(t, "human")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	items, err := f.apps.ListInstallations(ctx, f.ownerID, f.spaceID)
	if err != nil || len(items) != 1 {
		t.Fatalf("installation list: %v", err)
	}
	tx, err := f.store.BeginIdempotency(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	manifest := []string{"auth.authz:check", "auth.tokens:introspect"}
	if _, err := f.apps.Update(tx.Context(ctx), f.ownerID, f.appID, application.UpdateInput{ManifestPermissions: &manifest}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.apps.ApproveInstallationManifest(ctx, f.ownerID, f.spaceID, f.installationID, &items[0].ManifestETag)
		done <- err
	}()
	waitForGrantIdentityLock(t, ctx, f.store, done)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertPrincipalError(t, <-done, "PRECONDITION_FAILED")
	check, _, err := f.authz.Check(ctx, authorization.CheckRequest{
		MemberID: items[0].MemberID, Permission: "auth.tokens:introspect", ResourceSpace: f.spaceID,
	})
	if err != nil || check.Effect != engine.Deny {
		t.Fatalf("stale approval granted an unseen permission: %s, error=%v", check.Effect, err)
	}
}

func TestInstallationResumeRechecksApprovedPermissionsAfterLock(t *testing.T) {
	f := newApplicationListsFixture(t, "human")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := f.apps.ChangeInstallationStatus(ctx, f.ownerID, f.spaceID, f.installationID, "suspend"); err != nil {
		t.Fatal(err)
	}
	manifest := []string{"auth.authz:check", "auth.tokens:introspect"}
	if _, err := f.apps.Update(ctx, f.ownerID, f.appID, application.UpdateInput{ManifestPermissions: &manifest}); err != nil {
		t.Fatal(err)
	}
	items, err := f.apps.ListInstallations(ctx, f.ownerID, f.spaceID)
	if err != nil || len(items) != 1 || items[0].ResumeETag == "" || len(items[0].ApprovedPermissions) != 1 {
		t.Fatalf("suspended installation review: %v", err)
	}
	tx, err := f.store.BeginIdempotency(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := f.apps.ApproveInstallationManifest(tx.Context(ctx), f.ownerID, f.spaceID, f.installationID, &items[0].ManifestETag); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.apps.ChangeInstallationStatusIfMatch(ctx, f.ownerID, f.spaceID, f.installationID, "resume", &items[0].ResumeETag)
		done <- err
	}()
	waitForGrantIdentityLock(t, ctx, f.store, done)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertPrincipalError(t, <-done, "PRECONDITION_FAILED")
	after, err := f.apps.ListInstallations(ctx, f.ownerID, f.spaceID)
	if err != nil || len(after) != 1 || after[0].Status != "suspended" || after[0].ResumeETag == items[0].ResumeETag ||
		!slices.Equal(after[0].ApprovedPermissions, manifest) {
		t.Fatalf("stale resume changed the installation or hid the new review: %v", err)
	}
}

func TestPublicInstallationManifestApprovalHTTPRequiresHumanOrAgentDeltaCoverage(t *testing.T) {
	for _, principalType := range []string{"human", "agent"} {
		t.Run(principalType, func(t *testing.T) {
			ctx := context.Background()
			st, authz, apps, ownerID, spaceID, sessions, handler, appID := installationFixture(t, []string{"auth.authz:check"})
			installed, err := apps.InstallSpace(ctx, ownerID, appID, spaceID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Pool.Exec(ctx, `UPDATE applications SET visibility = 'public', review_status = 'approved',
				manifest_permissions = '["auth.authz:check","auth.tokens:introspect"]'::jsonb,
				allowed_scopes = '["auth.authz:check","auth.tokens:introspect"]'::jsonb WHERE id = $1`, appID); err != nil {
				t.Fatal(err)
			}
			actorID, token := ownerID, manifestToken(t, sessions, ownerID)
			if principalType == "agent" {
				created, _, err := (&agent.Service{Store: st}).Create(ctx, agent.CreateInput{OwnerMemberID: ownerID, Name: "Customer administrator"})
				if err != nil {
					t.Fatal(err)
				}
				actorID = created.ID
				for _, key := range []string{"auth.applications:manage", "auth.grants:assign"} {
					seedTestInlineGrant(t, st, spaceID, ownerID, actorID, key)
				}
				if _, err := st.Pool.Exec(ctx, `INSERT INTO assign_rights (id, holder_member_id, permission_keys, anchor_space_id, covers_subtree, source)
					VALUES ('ar_public_manifest_agent', $2, '["auth.tokens:introspect"]'::jsonb, $1, true, 'system')`, spaceID, actorID); err != nil {
					t.Fatal(err)
				}
				access, err := sessions.CreateAgentAccess(ctx, actorID, spaceID, security.DefaultApplicationAudience)
				if err != nil {
					t.Fatal(err)
				}
				token = access.AccessToken
			}
			if _, err := st.Pool.Exec(ctx, `UPDATE assign_rights SET revoked_at = now() WHERE holder_member_id = $1`, actorID); err != nil {
				t.Fatal(err)
			}
			if got := approveManifest(t, handler, spaceID, installed.ID, token); got.Code != http.StatusForbidden || !strings.Contains(got.Body.String(), "AUTHORITY_DELTA_NOT_COVERED") {
				t.Fatalf("uncovered public installation approval status=%d", got.Code)
			}
			if _, err := st.Pool.Exec(ctx, `UPDATE assign_rights SET revoked_at = NULL WHERE holder_member_id = $1`, actorID); err != nil {
				t.Fatal(err)
			}
			if got := approveManifest(t, handler, spaceID, installed.ID, token); got.Code != http.StatusOK {
				t.Fatalf("covered public installation approval status=%d body=%s", got.Code, got.Body.String())
			}
			decision, _, err := authz.Check(ctx, authorization.CheckRequest{MemberID: installed.MemberID, Permission: "auth.tokens:introspect", ResourceSpace: spaceID})
			if err != nil || decision.Effect != engine.Allow {
				t.Fatalf("approved installation authority=%s error=%v", decision.Effect, err)
			}
		})
	}
}
