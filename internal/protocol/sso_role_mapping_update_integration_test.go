package protocol

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/evenrel/evenrel/internal/plane/principal"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/stepup"
)

func TestSSORoleMappingUpdatePreservesIndependentAssignmentAuthority(t *testing.T) {
	f := newJITMappingFixture(t, false)
	ctx := t.Context()
	const updaterUser = "usr_sso_mapping_updater"
	if _, err := f.st.Pool.Exec(ctx, `INSERT INTO users(id,email,email_normalized,password_hash,status)
		VALUES ($1,'mapping-updater@example.test','mapping-updater@example.test','unused','active')`, updaterUser); err != nil {
		t.Fatal(err)
	}
	updater, err := f.st.Queries().CreateMemberWithPolicy(ctx, db.CreateMemberWithPolicyParams{
		ID: "mem_sso_mapping_updater", SpaceID: f.space, Name: "Mapping updater", Type: "human", BindingPolicy: "single",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.Queries().LinkUserMember(ctx, db.LinkUserMemberParams{UserID: updaterUser, MemberID: updater.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool.Exec(ctx, `INSERT INTO authorization_grants(id,space_id,permission_keys,grantee_member_id,scope,anchor_space_id,granted_by)
		VALUES ('grt_sso_mapping_updater',$1,'["auth.connections:manage","auth.grants:assign"]',$2,'space',$1,$3)`, f.space, updater.ID, f.owner); err != nil {
		t.Fatal(err)
	}
	const op = enterprise.SSOConnectionUpdateOperation
	oldTag := f.connection.ETag()
	initial := f.login(t, "existing-before-mapping-change", "engineering")
	f.svc.StepUp = f.svc.Sessions
	admin, err := f.svc.Sessions.CreateForMember(ctx, updaterUser, updater.ID, nil, "SSO mapping management", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	(&principal.API{Authorization: f.svc.Authorization, Sessions: f.svc.Sessions, Enterprise: f.svc}).Register(
		humago.New(mux, route.HumaConfig("Enterprise mapping management", "1")))
	host := httptest.NewTLSServer(route.Middleware(route.Principal, mux))
	t.Cleanup(host.Close)
	client := employeeLifecycleClient{server: host}
	prove := func(tag string, mappings map[string]string, claim *string) {
		t.Helper()
		digest, err := stepup.DigestValue(enterprise.SSORoleMappingUpdateRequest(f.space, f.connection.ID, tag, mappings, claim))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.st.Pool.Exec(ctx, `UPDATE sessions SET step_up_operation=$2, step_up_digest=$3,
			step_up_method='totp', step_up_expires_at=clock_timestamp()+interval '5 minutes' WHERE id=$1`, admin.SessionID, op, digest); err != nil {
			t.Fatal(err)
		}
	}
	patchBody := func(tag string, body map[string]any) employeeLifecycleResponse {
		t.Helper()
		return client.send(t, http.MethodPatch, "/v1/spaces/"+f.space+"/sso-connections/"+f.connection.ID,
			admin.AccessToken, "application/json", tag, body)
	}
	patch := func(tag string, mappings map[string]string) employeeLifecycleResponse {
		return patchBody(tag, map[string]any{"role_mappings": mappings})
	}
	mappings := map[string]string{"engineering": f.role, "platform": f.role, "managed-update": f.role}
	prove(oldTag, mappings, nil)
	patch(oldTag, map[string]string{"engineering": f.role}).requireStatus(t, http.StatusForbidden)
	patch(oldTag, mappings).requireError(t, http.StatusForbidden, "AUTHORITY_DELTA_NOT_COVERED")
	right, err := f.svc.Authorization.CreateAssignmentRight(ctx, f.owner, f.space, updater.ID, []string{"auth.members:read"}, f.space, "", false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool.Exec(ctx, `CREATE FUNCTION reject_sso_mapping_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.action='sso.connection.role_mappings.update' THEN RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; END; $$;
		CREATE TRIGGER reject_sso_mapping_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_sso_mapping_audit()`); err != nil {
		t.Fatal(err)
	}
	patch(oldTag, mappings).requireStatus(t, http.StatusServiceUnavailable)
	if _, err := f.st.Pool.Exec(ctx, `DROP TRIGGER reject_sso_mapping_audit ON audit_logs`); err != nil {
		t.Fatal(err)
	}
	updated := f.changeDuringOIDCLogin(t, "in-flight-before-mapping-change", func() employeeLifecycleResponse { return patch(oldTag, mappings) })
	connection := employeeLifecycleData[enterprise.Connection](t, updated)
	if updated.etag == oldTag || updated.etag == "" || connection.ID != f.connection.ID || connection.RoleMappings["managed-update"] != f.role {
		t.Fatal("updating the mapping did not return the current connection and version")
	}
	prove(oldTag, mappings, nil)
	patch(oldTag, mappings).requireStatus(t, http.StatusPreconditionFailed)
	if member := f.login(t, "new-mapping-member", "engineering", "managed-update"); f.grantCount(t, member) != 1 {
		t.Fatal("two matched sources duplicated the same role grant")
	}
	if _, err := f.st.Pool.Exec(ctx, `UPDATE assign_rights SET revoked_at=now() WHERE id=$1`, right.ID); err != nil {
		t.Fatal(err)
	}
	if member := f.login(t, "original-source-still-valid", "engineering"); f.grantCount(t, member) != 1 {
		t.Fatal("the update replaced the source of an unchanged mapping")
	}
	in := f.start(t, "changed-source-revoked", "engineering", "managed-update")
	before := f.counts(t)
	_, err = f.svc.Callback(ctx, in)
	f.assertDenied(t, err, "AUTHORITY_DELTA_NOT_COVERED", before)

	claim := "workforce_groups"
	claimBody := map[string]any{"groups_claim": claim}
	for _, invalidClaim := range []string{strings.Repeat("a", 129), "work\x00groups"} {
		prove(updated.etag, nil, &invalidClaim)
		patchBody(updated.etag, map[string]any{"groups_claim": invalidClaim}).requireStatus(t, http.StatusBadRequest)
	}
	prove(updated.etag, mappings, nil)
	patchBody(updated.etag, map[string]any{"role_mappings": mappings, "groups_claim": claim}).requireStatus(t, http.StatusForbidden)
	prove(updated.etag, nil, &claim)
	patchBody(updated.etag, claimBody).requireError(t, http.StatusForbidden, "AUTHORITY_DELTA_NOT_COVERED")
	patchBody(updated.etag, map[string]any{"groups_claim": "other_claim"}).requireStatus(t, http.StatusForbidden)
	patchBody(updated.etag, map[string]any{"role_mappings": map[string]string{}, "groups_claim": claim}).requireStatus(t, http.StatusForbidden)
	reset := ""
	prove(updated.etag, nil, &reset)
	same := employeeLifecycleData[enterprise.Connection](t, patchBody(updated.etag, map[string]any{"groups_claim": reset}))
	if same.GroupsClaim != "groups" || !maps.Equal(same.RoleMappings, mappings) || f.grantCount(t, f.login(t, "unchanged-source-owner", "engineering")) != 1 {
		t.Fatal("an unchanged claim transferred authority or discarded mappings")
	}
	prove(updated.etag, nil, &claim)
	patchBody(updated.etag, claimBody).requireStatus(t, http.StatusPreconditionFailed)
	reissued, err := f.svc.Authorization.CreateAssignmentRight(ctx, f.owner, f.space, updater.ID, []string{"auth.members:read"}, f.space, "", false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	prove(same.ETag(), nil, &claim)
	if _, err := f.st.Pool.Exec(ctx, `CREATE TRIGGER reject_sso_mapping_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_sso_mapping_audit()`); err != nil {
		t.Fatal(err)
	}
	patchBody(same.ETag(), claimBody).requireStatus(t, http.StatusServiceUnavailable)
	if _, err := f.st.Pool.Exec(ctx, `DROP TRIGGER reject_sso_mapping_audit ON audit_logs`); err != nil {
		t.Fatal(err)
	}
	switched := employeeLifecycleData[enterprise.Connection](t, f.changeDuringOIDCLogin(t, "in-flight-before-claim-change", func() employeeLifecycleResponse {
		return patchBody(same.ETag(), claimBody)
	}))
	if switched.GroupsClaim != claim || !maps.Equal(switched.RoleMappings, mappings) || switched.ETag() == same.ETag() {
		t.Fatal("changing only the claim did not preserve the complete role map")
	}
	var sourcesMatch bool
	if err := f.st.Pool.QueryRow(ctx, `SELECT count(*)=$2 AND bool_and(src->>'member_id'=$3 AND src->>'user_id'=$4)
		FROM sso_connections c, jsonb_each(c.role_mapping_authority) e(name,src) WHERE c.id=$1`,
		f.connection.ID, len(mappings), updater.ID, updaterUser).Scan(&sourcesMatch); err != nil || !sourcesMatch {
		t.Fatal("all retained mappings must belong to the new claim's verified configurator", err)
	}
	if err := f.svc.Authorization.RevokeAssignmentRight(ctx, f.owner, f.space, reissued.ID); err != nil {
		t.Fatal(err)
	}
	started, err := f.svc.Start(ctx, f.connection.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(started.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	f.provider.addCode(started.State, oidcTestCode{nonce: target.Query().Get("nonce"), subject: "changed-claim-revoked",
		email: "changed-claim-revoked@example.test", emailVerified: true, extra: map[string]any{claim: []string{"engineering"}}})
	before = f.counts(t)
	_, err = f.svc.Callback(ctx, enterprise.CallbackInput{ConnectionID: f.connection.ID, State: started.State, Code: started.State})
	f.assertDenied(t, err, "AUTHORITY_DELTA_NOT_COVERED", before)
	cleared := map[string]string{}
	prove(switched.ETag(), cleared, &reset)
	final := employeeLifecycleData[enterprise.Connection](t, patchBody(switched.ETag(), map[string]any{"role_mappings": cleared, "groups_claim": reset}))
	if final.GroupsClaim != "groups" || len(final.RoleMappings) != 0 || f.grantCount(t, initial) != 1 {
		t.Fatal("clearing mappings changed already granted roles")
	}
	if member := f.login(t, "future-without-mapping", "engineering", "managed-update"); f.grantCount(t, member) != 0 {
		t.Fatal("a removed mapping granted a role")
	}
	var auditCount, switches int
	if err := f.st.Pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE metadata->>'groups_claim_changed'='true') FROM audit_logs WHERE action='sso.connection.role_mappings.update'
		AND resource_id=$1 AND member_id=$2 AND metadata::text NOT LIKE '%managed-update%' AND metadata::text NOT LIKE '%workforce_groups%'`, f.connection.ID, updater.ID).Scan(&auditCount, &switches); err != nil || auditCount != 4 || switches != 2 {
		t.Fatalf("expected attributed audits without group or claim names, records=%d switches=%d err=%v", auditCount, switches, err)
	}
}

func (f *jitMappingFixture) changeDuringOIDCLogin(t *testing.T, subject string, update func() employeeLifecycleResponse) employeeLifecycleResponse {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	inFlight := f.startWithExchange(t, subject, []string{"engineering"}, func(ctx context.Context) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	completed := make(chan error, 1)
	go func() {
		_, err := f.svc.Callback(ctx, inFlight)
		completed <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the in-flight login did not reach its upstream exchange")
	}
	before := f.counts(t)
	response := update()
	response.requireStatus(t, http.StatusOK)
	release <- struct{}{}
	select {
	case err := <-completed:
		f.assertDenied(t, err, "conflict", before)
	case <-ctx.Done():
		t.Fatal("the in-flight login did not finish after the mapping update")
	}
	return response
}
