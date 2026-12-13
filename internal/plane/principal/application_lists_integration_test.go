package principal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/member"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/jackc/pgx/v5/pgtype"
)

type applicationListsFixture struct {
	store                                *store.Store
	authz                                *authorization.Service
	apps                                 *application.Service
	sessions                             *session.Service
	handler                              http.Handler
	ownerID, actorID, parentID, spaceID  string
	token, userID, appID, installationID string
}

func newApplicationListsFixture(t *testing.T, kind string) applicationListsFixture {
	t.Helper()
	ctx := context.Background()
	st, authz, apps, ownerID, spaceID, sessions, handler, appID := installationFixture(t, []string{"auth.authz:check"})
	installed, err := apps.InstallSpace(ctx, ownerID, appID, spaceID)
	if err != nil {
		t.Fatal(err)
	}
	f := applicationListsFixture{store: st, authz: authz, apps: apps, sessions: sessions, handler: handler,
		ownerID: ownerID, actorID: ownerID, spaceID: spaceID, userID: "usr_principal_actor", appID: appID, installationID: installed.ID}
	if kind == "human" {
		tokens, err := sessions.CreateForMember(ctx, f.userID, ownerID, nil, "test", 1)
		if err != nil {
			t.Fatal(err)
		}
		f.token = tokens.AccessToken
		return f
	}
	// These persisted fixtures exercise management authorization, not the
	// separately gated empty-deployment OAuth delegation scenario.
	agents := &agent.Service{Store: st}
	expiresAt := time.Now().Add(time.Hour).Truncate(time.Second)
	for _, name := range []string{"List manager parent", "List manager caller"} {
		created, _, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: f.actorID, Name: name, ExpiresAt: expiresAt})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authz.ReplaceAgentGrants(ctx, f.actorID, spaceID, created.ID, []string{"auth.applications:manage", "auth.members:read"}, "space", spaceID); err != nil {
			t.Fatal(err)
		}
		f.parentID, f.actorID = f.actorID, created.ID
	}
	issued, err := sessions.CreateAgentAccess(ctx, f.actorID, spaceID, security.DefaultApplicationAudience)
	if err != nil {
		t.Fatal(err)
	}
	f.token, f.userID = issued.AccessToken, ""
	return f
}

func (f applicationListsFixture) request(ctx context.Context, list string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/v1/spaces/"+f.spaceID+"/"+list, nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+f.token)
	out := httptest.NewRecorder()
	f.handler.ServeHTTP(out, req)
	return out
}

func applicationListPermission(list string) string {
	if list == "applications" || list == "installable-applications" {
		return "auth.applications:manage"
	}
	return "auth.members:read"
}

func TestApplicationListsHTTPUsesCurrentAuthority(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"human", "agent"} {
		for _, change := range []string{"active", "deprecated", "group_scope", "disabled", "principal_kind", "envelope", "token_scope", "owner_permission", "owner_inactive"} {
			if kind == "human" && slices.Contains([]string{"token_scope", "owner_permission", "owner_inactive"}, change) {
				continue
			}
			t.Run(kind+"/"+change, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newApplicationListsFixture(t, kind)
				var err error
				switch change {
				case "deprecated", "disabled":
					_, err = f.store.Pool.Exec(ctx, `UPDATE permissions SET status = $1 WHERE key IN ('auth.applications:manage', 'auth.members:read')`, change)
				case "principal_kind":
					_, err = f.store.Pool.Exec(ctx, `UPDATE permissions SET principal_kinds = '["application"]' WHERE key IN ('auth.applications:manage', 'auth.members:read')`)
				case "envelope":
					_, err = f.store.Pool.Exec(ctx, `INSERT INTO space_envelopes (space_id) VALUES ($1)`, f.spaceID)
				case "group_scope", "owner_permission":
					id := f.actorID
					var groupID string
					if change == "owner_permission" {
						id = f.ownerID
					} else {
						group, groupErr := f.authz.CreateGroup(ctx, f.ownerID, f.spaceID, "Only this team", "")
						if groupErr != nil {
							t.Fatal(groupErr)
						}
						groupID = group.ID
					}
					_, err = f.store.Pool.Exec(ctx, `UPDATE authorization_grants SET revoked_at = now() WHERE grantee_member_id = $1`, id)
					if err == nil && change == "group_scope" {
						_, err = f.store.Pool.Exec(ctx, `INSERT INTO authorization_grants
							(id, space_id, permission_keys, grantee_member_id, scope, anchor_group_id, granted_by)
							VALUES ('grt_app_lists_group', $1, '["auth.applications:manage","auth.members:read"]', $2, 'group_tree', $3, $4)`, f.spaceID, id, groupID, f.ownerID)
					}
				case "owner_inactive":
					err = f.store.InTx(ctx, func(q *db.Queries) error {
						return q.SetMemberStatus(ctx, db.SetMemberStatusParams{ID: f.ownerID, SpaceID: f.spaceID, Status: "suspended"})
					})
				case "token_scope":
					issued, issueErr := f.sessions.CreateAgentDelegatedAccess(ctx, f.actorID, f.spaceID, security.DefaultApplicationAudience, f.parentID, []string{"auth.authz:check"}, 0)
					err, f.token = issueErr, issued.AccessToken
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, list := range []string{"applications", "installations", "installable-applications"} {
					request := authorization.CheckRequest{MemberID: f.actorID, Permission: applicationListPermission(list), ResourceSpace: f.spaceID}
					if change == "token_scope" {
						request.TokenScopes = []string{"auth.authz:check"}
					}
					decision, _, err := f.authz.Check(ctx, request)
					if err != nil {
						t.Fatal(err)
					}
					out := f.request(ctx, list)
					if change == "active" || change == "deprecated" {
						expected := f.appID
						switch list {
						case "applications":
							var published struct {
								Data []application.PublishedApplication `json:"data"`
							}
							if json.Unmarshal(out.Body.Bytes(), &published) != nil || len(published.Data) != 1 ||
								published.Data[0].TokenEndpointAuthMethod != "none" || strings.Contains(out.Body.String(), `"client_secret"`) {
								t.Fatalf("%s publisher metadata did not describe the public client safely", kind)
							}
						case "installations":
							expected = f.installationID
						case "installable-applications":
							expected = `"data":[]`
						}
						if decision.Effect != engine.Allow || out.Code != http.StatusOK || !strings.Contains(out.Body.String(), expected) {
							t.Fatalf("%s active authority denied: check=%s HTTP=%d", list, decision.Code, out.Code)
						}
					} else if decision.Effect != engine.Deny || out.Code != http.StatusForbidden || !strings.Contains(out.Body.String(), `"code":"`+decision.Code+`"`) || strings.Contains(out.Body.String(), `"data"`) {
						t.Fatalf("%s differs from unified check or disclosed data: check=%s HTTP=%d", list, decision.Code, out.Code)
					}
				}
			})
		}
	}
}

func TestApplicationListsHTTPRequiresEachListsOwnPermission(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"human", "agent"} {
		for _, allowed := range []string{"applications", "installations"} {
			t.Run(kind+"/"+allowed, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newApplicationListsFixture(t, kind)
				if _, err := f.store.Pool.Exec(ctx, `UPDATE authorization_grants SET revoked_at = now() WHERE grantee_member_id = $1`, f.actorID); err != nil {
					t.Fatal(err)
				}
				seedTestInlineGrant(t, f.store, f.spaceID, f.ownerID, f.actorID, applicationListPermission(allowed))
				for _, list := range []string{"applications", "installations", "installable-applications"} {
					want := http.StatusForbidden
					if list == allowed || allowed == "applications" && list == "installable-applications" {
						want = http.StatusOK
					}
					out := f.request(ctx, list)
					if out.Code != want || want == http.StatusForbidden && strings.Contains(out.Body.String(), `"data"`) {
						t.Fatalf("%s holding only %s: status=%d want=%d", list, applicationListPermission(allowed), out.Code, want)
					}
				}
			})
		}
	}
}

func TestInstallableApplicationsRestrictsPublishedManifestsAndOverlappingScopes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, authz, apps, ownerID, spaceID, sessions, handler, appID := installationFixture(t, []string{"auth.authz:check"})
	root := applicationListsFixture{handler: handler, spaceID: spaceID, token: manifestToken(t, sessions, ownerID)}
	customer, owner, err := authz.CreateSpace(ctx, "usr_principal_actor", "Other customer", "installable-customer")
	if err != nil {
		t.Fatal(err)
	}
	seedTestInlineGrant(t, st, customer.ID, owner.ID, owner.ID, "auth.applications:manage")
	other := applicationListsFixture{handler: handler, spaceID: customer.ID, token: manifestToken(t, sessions, owner.ID)}
	list := func(f applicationListsFixture, query string, ids ...string) []application.InstallableApplication {
		t.Helper()
		response := f.request(ctx, "installable-applications"+query)
		var result struct {
			Data []application.InstallableApplication `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Data == nil || len(result.Data) != len(ids) {
			t.Fatalf("candidate list status=%d count=%d want=%d", response.Code, len(result.Data), len(ids))
		}
		for _, hidden := range []string{"space_id", "client_id", "redirect_uris", "pending_manifest", "auth.audit:write", "review_status", "client_secret", "token_endpoint_auth_method"} {
			if strings.Contains(response.Body.String(), hidden) {
				t.Fatalf("candidate list exposed %s", hidden)
			}
		}
		for index, item := range result.Data {
			if item.ID != ids[index] || item.Name == "" || !slices.Equal(item.ManifestPermissions, []string{"auth.authz:check"}) || len(item.ManifestETag) != 66 {
				t.Fatalf("unexpected candidate at position %d", index)
			}
		}
		return result.Data
	}
	if _, err := apps.Register(ctx, ownerID, application.RegisterInput{
		SpaceID: spaceID, Name: "Sign-in only", ManifestPermissions: []string{}, HumanOIDCEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	public, err := apps.Register(ctx, ownerID, application.RegisterInput{
		SpaceID: spaceID, Name: "Accounting", ManifestPermissions: []string{"auth.authz:check"}, Visibility: "public",
	})
	if err != nil {
		t.Fatal(err)
	}
	list(root, "", appID)
	list(other, "")
	if _, err := st.Pool.Exec(ctx, `UPDATE applications SET review_status='approved', manifest_permissions=pending_manifest_permissions,
		pending_manifest_permissions=NULL WHERE id=$1`, public.ID); err != nil {
		t.Fatal(err)
	}
	rootApps := list(root, "", public.ID, appID)
	customerApps := list(other, "", public.ID)
	if rootApps[0].ManifestETag == customerApps[0].ManifestETag || customerApps[0].Visibility != "public" || rootApps[1].Visibility != "private" {
		t.Fatal("candidate review was not bound to the customer or had an invalid visibility")
	}
	if got := patchApplication(t, handler, public.ID, root.token, `{"manifest_permissions":["auth.audit:write"]}`); got.Code != http.StatusOK {
		t.Fatalf("proposing a public change: status=%d", got.Code)
	}
	if list(other, "", public.ID)[0].ManifestETag != customerApps[0].ManifestETag {
		t.Fatal("unpublished proposal affected the installation ETag")
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE applications SET status='suspended' WHERE id=$1`, public.ID); err != nil {
		t.Fatal(err)
	}
	list(other, "")
	if _, err := st.Pool.Exec(ctx, `UPDATE spaces SET parent_id=$1 WHERE id=$2`, spaceID, customer.ID); err != nil {
		t.Fatal(err)
	}
	list(other, "", appID)
	child, err := apps.InstallSpace(ctx, owner.ID, appID, customer.ID)
	if err != nil {
		t.Fatal(err)
	}
	list(other, "")
	list(root, "", appID)
	list(root, "?scope=space_tree")
	if _, err := apps.ChangeInstallationStatus(ctx, owner.ID, customer.ID, child.ID, "uninstall"); err != nil {
		t.Fatal(err)
	}
	tree := list(root, "?scope=space_tree", appID)
	installed, err := apps.InstallIfMatch(ctx, ownerID, appID, spaceID, "space_tree", "", &tree[0].ManifestETag)
	if err != nil {
		t.Fatal(err)
	}
	list(other, "")
	if _, err := apps.ChangeInstallationStatus(ctx, ownerID, spaceID, installed.ID, "suspend"); err != nil {
		t.Fatal(err)
	}
	list(root, "")
	list(other, "")
	if _, err := apps.ChangeInstallationStatus(ctx, ownerID, spaceID, installed.ID, "uninstall"); err != nil {
		t.Fatal(err)
	}
	list(other, "", appID)
	for _, status := range []string{"deprecated", "disabled"} {
		if _, err := st.Pool.Exec(ctx, `UPDATE permissions SET status=$1 WHERE key='auth.authz:check'`, status); err != nil {
			t.Fatal(err)
		}
		list(root, "")
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE permissions SET status='active', principal_kinds='["human"]' WHERE key='auth.authz:check'`); err != nil {
		t.Fatal(err)
	}
	list(root, "")
}

func TestInstallableApplicationsConditionalInstallPreservesStepUpAndBindsGroup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, _, apps, actorID, spaceID, sessions, handler, appID := installationFixture(t, []string{"auth.authz:check"})
	installationGroups(t, st, spaceID)
	tokens, err := sessions.CreateForMember(ctx, "usr_principal_actor", actorID, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	f := applicationListsFixture{handler: handler, spaceID: spaceID, token: tokens.AccessToken}
	for _, query := range []string{"?scope=group", "?scope=group_tree", "?scope=invalid", "?scope=space&anchor_group_id=grp_install_root"} {
		if out := f.request(ctx, "installable-applications"+query); out.Code != http.StatusBadRequest || strings.Contains(out.Body.String(), `"data"`) {
			t.Fatalf("invalid target %s status=%d", query, out.Code)
		}
	}
	tag := func(query string) string {
		t.Helper()
		out := f.request(ctx, "installable-applications"+query)
		var result struct {
			Data []application.InstallableApplication `json:"data"`
		}
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &result) != nil || len(result.Data) != 1 || result.Data[0].ID != appID {
			t.Fatalf("group discovery %s failed: status=%d", query, out.Code)
		}
		return result.Data[0].ManifestETag
	}
	const query = "?scope=group_tree&anchor_group_id=grp_install_root"
	old := tag(query)
	next := []string{"auth.authz:check", "auth.tokens:introspect"}
	if _, err := apps.Update(ctx, actorID, appID, application.UpdateInput{ManifestPermissions: &next}); err != nil {
		t.Fatal(err)
	}
	current := tag(query)
	payload := map[string]any{"application_id": appID, "scope": "group_tree", "anchor_group_id": "grp_install_root"}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	payload["space_id"] = spaceID
	seedStepUpProof(t, st, tokens.SessionID, "installations.create", payload)
	post := func(matches ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/spaces/"+spaceID+"/installations", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+f.token)
		req.Header.Set("Content-Type", "application/json")
		for _, match := range matches {
			req.Header.Add("If-Match", match)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	for _, matches := range [][]string{
		{old}, {""}, {"*"}, {current, current}, {tag("")},
		{tag("?scope=group&anchor_group_id=grp_install_root")}, {tag("?scope=group_tree&anchor_group_id=grp_install_other")},
	} {
		out := post(matches...)
		if out.Code != http.StatusPreconditionFailed || !strings.Contains(out.Body.String(), "PRECONDITION_FAILED") {
			t.Fatalf("stale or mismatched installation request status=%d", out.Code)
		}
	}
	if rows, err := apps.ListInstallations(ctx, actorID, spaceID); err != nil || len(rows) != 0 {
		t.Fatalf("rejected conditional install persisted an installation: %v", err)
	}
	out := post(current)
	var result struct {
		Data application.Installation `json:"data"`
	}
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &result) != nil ||
		!slices.Equal(result.Data.ApprovedPermissions, next) || result.Data.AnchorGroupID != "grp_install_root" {
		t.Fatalf("conditional install did not preserve step-up for the selected scope: status=%d", out.Code)
	}
}

func TestInstallableApplicationsRechecksVersionAfterPublisherLock(t *testing.T) {
	t.Parallel()
	st, _, apps, actorID, spaceID, _, _, appID := installationFixture(t, []string{"auth.authz:check"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	items, err := apps.ListInstallable(ctx, actorID, spaceID, "space", "")
	if err != nil || len(items) != 1 {
		t.Fatalf("initial installation review: %v", err)
	}
	publisher, err := st.BeginIdempotency(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = publisher.Rollback(context.Background()) }()
	expanded := []string{"auth.authz:check", "auth.tokens:introspect"}
	if _, err := apps.Update(publisher.Context(ctx), actorID, appID, application.UpdateInput{ManifestPermissions: &expanded}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := apps.InstallIfMatch(ctx, actorID, appID, spaceID, "space", "", &items[0].ManifestETag)
		done <- err
	}()
	waitForGrantIdentityLock(t, ctx, st, done)
	if err := publisher.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertPrincipalError(t, <-done, "PRECONDITION_FAILED")
	var artifacts int
	if err := st.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM application_installations WHERE application_id=$1)
		+ (SELECT count(*) FROM members WHERE type='application' AND space_id=$2)
		+ (SELECT count(*) FROM roles WHERE managed AND space_id=$2 AND name LIKE 'application:ins_%')
		+ (SELECT count(*) FROM audit_logs WHERE action='application.install' AND application_id=$1)`, appID, spaceID).Scan(&artifacts); err != nil || artifacts != 0 {
		t.Fatalf("stale installation created managed state or successful audits: count=%d error=%v", artifacts, err)
	}
}

func TestApplicationListsHTTPPreservesConfigurationLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newApplicationListsFixture(t, "human")
	public, err := f.apps.Register(ctx, f.ownerID, application.RegisterInput{SpaceID: f.spaceID, Name: "Pending publisher", ManifestPermissions: []string{"auth.authz:check"}, Visibility: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.apps.ChangeInstallationStatus(ctx, f.ownerID, f.spaceID, f.installationID, "suspend"); err != nil {
		t.Fatal(err)
	}
	out := f.request(ctx, "applications")
	var published struct {
		Data []application.PublishedApplication `json:"data"`
	}
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &published) != nil || !slices.ContainsFunc(published.Data, func(app application.PublishedApplication) bool {
		return app.ID == public.ID && app.ReviewStatus == "pending" && len(app.ManifestPermissions) == 0 && slices.Equal(app.PendingManifestPermissions, []string{"auth.authz:check"})
	}) {
		t.Fatalf("list hid or changed pending publisher configuration: status=%d", out.Code)
	}
	out = f.request(ctx, "installations")
	var installed struct {
		Data []application.Installation `json:"data"`
	}
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &installed) != nil || len(installed.Data) != 1 || installed.Data[0].ID != f.installationID || installed.Data[0].Status != "suspended" {
		t.Fatalf("list hid suspended installation configuration: status=%d", out.Code)
	}
	if _, err := f.apps.ChangeInstallationStatus(ctx, f.ownerID, f.spaceID, f.installationID, "uninstall"); err != nil {
		t.Fatal(err)
	}
	out = f.request(ctx, "installations")
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &installed) != nil || installed.Data == nil || len(installed.Data) != 0 {
		t.Fatalf("list retained uninstalled configuration: status=%d", out.Code)
	}
}

func TestApplicationListsHTTPRechecksAuthorityAfterWaiting(t *testing.T) {
	t.Parallel()
	for _, list := range []string{"applications", "installations", "installable-applications"} {
		for _, change := range []string{"binding", "account", "owner", "parent", "grant", "owner_grant", "disabled", "expires_after_node_wait"} {
			t.Run(list+"/"+change, func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				kind := "human"
				if slices.Contains([]string{"owner", "parent", "owner_grant"}, change) {
					kind = "agent"
				}
				f := newApplicationListsFixture(t, kind)
				barrier, err := f.store.BeginIdempotency(ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = barrier.Rollback(context.Background()) })
				if err := f.store.InTx(barrier.Context(ctx), func(q *db.Queries) error {
					if change == "expires_after_node_wait" {
						_, err := q.LockSpaceForAuthorization(ctx, db.LockSpaceForAuthorizationParams{ID: f.spaceID})
						return err
					}
					if err := member.LockChainsTx(ctx, q, f.actorID); err != nil {
						return err
					}
					switch change {
					case "binding":
						return q.RevokeUserMember(ctx, db.RevokeUserMemberParams{UserID: f.userID, MemberID: f.actorID})
					case "account":
						return q.SetUserStatus(ctx, db.SetUserStatusParams{ID: f.userID, Status: "disabled"})
					case "owner", "parent":
						id := f.ownerID
						if change == "parent" {
							id = f.parentID
						}
						return q.SetMemberStatus(ctx, db.SetMemberStatusParams{ID: id, SpaceID: f.spaceID, Status: "suspended"})
					case "disabled":
						return nil
					default:
						id := f.actorID
						if change == "owner_grant" {
							id = f.ownerID
						}
						grants, err := q.ListMemberAssignments(ctx, db.ListMemberAssignmentsParams{MemberID: pgtype.Text{String: id, Valid: true}})
						if err != nil {
							return err
						}
						for _, grant := range grants {
							if err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: grant.GrantID}); err != nil {
								return err
							}
						}
						return nil
					}
				}); err != nil {
					t.Fatal(err)
				}
				var expiresAt time.Time
				if change == "expires_after_node_wait" {
					// Start the window only once the node is locked. Both the SQL
					// lookup and the service must see a live binding on entry.
					if err := f.store.Pool.QueryRow(ctx, `UPDATE user_members
						SET expires_at = GREATEST(clock_timestamp(), $3::timestamptz) + interval '3 seconds'
						WHERE user_id=$1 AND member_id=$2 AND status='active' AND revoked_at IS NULL
						RETURNING expires_at`, f.userID, f.actorID, time.Now().UTC()).Scan(&expiresAt); err != nil {
						t.Fatal(err)
					}
				}
				completed := make(chan error, 1)
				var out *httptest.ResponseRecorder
				go func() {
					out = f.request(ctx, list)
					completed <- fmt.Errorf("HTTP status %d", out.Code)
				}()
				waitForGrantIdentityLock(t, ctx, f.store, completed)
				if change == "disabled" {
					if _, err := f.store.Pool.Exec(ctx, `UPDATE permissions SET status = 'disabled' WHERE key = $1`, applicationListPermission(list)); err != nil {
						t.Fatal(err)
					}
				}
				if change == "expires_after_node_wait" {
					if _, err := f.store.Pool.Exec(ctx, "SELECT pg_sleep_until($1::timestamptz)", expiresAt); err != nil {
						t.Fatal(err)
					}
					timer := time.NewTimer(time.Until(expiresAt))
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				}
				if err := barrier.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case <-completed:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				status, code := http.StatusForbidden, "NO_MATCHING_PERMISSION"
				switch change {
				case "binding", "account", "expires_after_node_wait":
					status, code = http.StatusUnauthorized, "UNAUTHENTICATED"
				case "owner", "parent":
					code = "OWNER_INACTIVE"
				case "owner_grant":
					code = "OWNER_ENVELOPE_EXCLUDED"
				case "disabled":
					code = "PERMISSION_DISABLED"
				}
				if out.Code != status || !strings.Contains(out.Body.String(), `"code":"`+code+`"`) || strings.Contains(out.Body.String(), `"data"`) {
					t.Fatalf("%s retained revoked %s authority: status=%d want=%s", list, change, out.Code, code)
				}
			})
		}
	}
}

func TestApplicationListsHTTPRetainsIdentityLocksUntilCommit(t *testing.T) {
	t.Parallel()
	for _, list := range []string{"applications", "installations", "installable-applications"} {
		for _, change := range []string{"binding", "account", "owner", "parent"} {
			t.Run(list+"/"+change, func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				kind := "human"
				if change == "owner" || change == "parent" {
					kind = "agent"
				}
				f := newApplicationListsFixture(t, kind)
				read, err := f.store.BeginIdempotency(ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = read.Rollback(context.Background()) })
				if out := f.request(read.Context(ctx), list); out.Code != http.StatusOK {
					t.Fatalf("valid list denied: status=%d", out.Code)
				}
				writer := make(chan error, 1)
				go func() {
					if change == "binding" {
						writer <- f.authz.RevokeOwnBinding(ctx, f.userID, f.actorID)
						return
					}
					writer <- f.store.InTx(ctx, func(q *db.Queries) error {
						if change == "account" {
							return q.SetUserStatus(ctx, db.SetUserStatusParams{ID: f.userID, Status: "disabled"})
						}
						id := f.ownerID
						if change == "parent" {
							id = f.parentID
						}
						return q.SetMemberStatus(ctx, db.SetMemberStatusParams{ID: id, SpaceID: f.spaceID, Status: "suspended"})
					})
				}()
				waitForGrantIdentityLock(t, ctx, f.store, writer)
				if err := read.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-writer:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				out := f.request(ctx, list)
				if out.Code == http.StatusOK || strings.Contains(out.Body.String(), f.appID) || strings.Contains(out.Body.String(), f.installationID) {
					t.Fatalf("next list retained revoked identity: status=%d", out.Code)
				}
			})
		}
	}
}

func TestApplicationListsDomainUsesIdentityAndTokenScope(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"human", "agent"} {
		changes := []string{"token_scope", "binding", "wrong_user", "missing_authorizer"}
		if kind == "agent" {
			changes = []string{"token_scope", "owner", "missing_authorizer"}
		}
		for _, change := range changes {
			t.Run(kind+"/"+change, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newApplicationListsFixture(t, kind)
				if kind == "human" {
					ctx = authorization.WithHumanActor(ctx, f.actorID, f.userID)
				}
				code := "UNAUTHENTICATED"
				switch change {
				case "token_scope":
					ctx = authorization.WithTokenScopes(ctx, f.actorID, []string{"auth.authz:check"})
					code = "TOKEN_SCOPE_EXCLUDED"
				case "wrong_user":
					ctx = authorization.WithHumanActor(ctx, "mem_different", f.userID)
				case "binding":
					if err := f.authz.RevokeOwnBinding(ctx, f.userID, f.actorID); err != nil {
						t.Fatal(err)
					}
				case "owner":
					if err := f.store.InTx(ctx, func(q *db.Queries) error {
						return q.SetMemberStatus(ctx, db.SetMemberStatusParams{ID: f.ownerID, SpaceID: f.spaceID, Status: "suspended"})
					}); err != nil {
						t.Fatal(err)
					}
					code = "OWNER_INACTIVE"
				case "missing_authorizer":
					f.apps = &application.Service{Store: f.store}
					code = "UNAVAILABLE"
				}
				published, err := f.apps.ListPublished(ctx, f.actorID, f.spaceID)
				assertPrincipalError(t, err, code)
				if published != nil {
					t.Fatal("domain denial returned application data")
				}
				candidates, err := f.apps.ListInstallable(ctx, f.actorID, f.spaceID, "space", "")
				assertPrincipalError(t, err, code)
				if candidates != nil {
					t.Fatal("domain denial returned installable applications")
				}
				installed, err := f.apps.ListInstallations(ctx, f.actorID, f.spaceID)
				assertPrincipalError(t, err, code)
				if installed != nil {
					t.Fatal("domain denial returned installation data")
				}
			})
		}
	}
}

func TestApplicationListsHTTPKeepsSpaceIsolationAndEmptyArrays(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"human", "agent"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newApplicationListsFixture(t, kind)
			other, actor, err := f.authz.CreateSpace(ctx, "usr_principal_actor", "Other publisher", "other-publisher")
			if err != nil {
				t.Fatal(err)
			}
			seedTestInlineGrant(t, f.store, other.ID, actor.ID, actor.ID, "auth.applications:manage")
			original := f
			f.spaceID = other.ID
			for _, list := range []string{"applications", "installations", "installable-applications"} {
				if out := f.request(ctx, list); out.Code != http.StatusForbidden || strings.Contains(out.Body.String(), `"data"`) {
					t.Fatalf("%s switched to another membership or crossed Space: status=%d", list, out.Code)
				}
			}
			f.token = manifestToken(t, f.sessions, actor.ID)
			for _, list := range []string{"applications", "installations", "installable-applications"} {
				out := f.request(ctx, list)
				var response struct {
					Data []json.RawMessage `json:"data"`
				}
				if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &response) != nil || response.Data == nil || len(response.Data) != 0 {
					t.Fatalf("authorized empty %s did not return []: status=%d", list, out.Code)
				}
			}
			for _, list := range []string{"applications", "installations"} {
				out := original.request(ctx, list)
				if out.Code != http.StatusOK || !strings.Contains(out.Body.String(), original.appID) {
					t.Fatalf("original authorized %s changed: status=%d", list, out.Code)
				}
			}
		})
	}
}

func TestApplicationListsHTTPFailsClosedOnPersistedDecodeErrors(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"redirects", "manifest", "pending_manifest", "approved_permissions"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newApplicationListsFixture(t, "human")
			// A later malformed row must not leak earlier successfully decoded rows.
			second, err := f.apps.Register(ctx, f.ownerID, application.RegisterInput{SpaceID: f.spaceID, Name: "Later app", ManifestPermissions: []string{"auth.authz:check"}})
			if err != nil {
				t.Fatal(err)
			}
			installed, err := f.apps.InstallSpace(ctx, f.ownerID, second.ID, f.spaceID)
			if err != nil {
				t.Fatal(err)
			}
			list := "applications"
			switch field {
			case "redirects":
				_, err = f.store.Pool.Exec(ctx, `UPDATE applications SET redirect_uris = '[1]' WHERE id = $1`, second.ID)
			case "manifest":
				_, err = f.store.Pool.Exec(ctx, `UPDATE applications SET manifest_permissions = '[1]' WHERE id = $1`, second.ID)
			case "pending_manifest":
				_, err = f.store.Pool.Exec(ctx, `UPDATE applications SET visibility = 'public', review_status = 'approved', pending_manifest_permissions = '[1]' WHERE id = $1`, second.ID)
			case "approved_permissions":
				list = "installations"
				_, err = f.store.Pool.Exec(ctx, `UPDATE application_installations SET approved_permissions = '[1]' WHERE id = $1`, installed.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			out := f.request(ctx, list)
			if out.Code != http.StatusServiceUnavailable || !strings.Contains(out.Body.String(), "UNAVAILABLE") || strings.Contains(out.Body.String(), `"data"`) {
				t.Fatalf("%s returned malformed or partial data: status=%d", list, out.Code)
			}
			if list == "applications" {
				rows, err := f.apps.ListPublished(ctx, f.actorID, f.spaceID)
				if err == nil || rows != nil {
					t.Fatal("application domain returned partial results")
				}
			} else {
				rows, err := f.apps.ListInstallations(ctx, f.actorID, f.spaceID)
				if err == nil || rows != nil {
					t.Fatal("installation domain returned partial results")
				}
			}
		})
	}
}
