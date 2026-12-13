package principal

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/security"
)

func TestUserSessionRevocationAuditRollsBackOnFailure(t *testing.T) {
	for _, selected := range []bool{false, true} {
		for _, operation := range []string{"revoke", "logout", "logout_all"} {
			name := operation + "/unselected"
			if selected {
				name = operation + "/selected"
			}
			t.Run(name, func(t *testing.T) {
				ctx := context.Background()
				st, authz, member, spaceID, sessions, _ := newPrincipalFixture(t)
				actorMember := ""
				if selected {
					actorMember = member.ID
				}
				actor, err := sessions.CreateForMember(ctx, "usr_principal_actor", actorMember, nil, "actor", 1)
				if err != nil {
					t.Fatal(err)
				}
				target, err := sessions.CreateForMember(ctx, "usr_principal_actor", member.ID, nil, "target", 1)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.Pool.Exec(ctx, `
					CREATE SEQUENCE session_audit_failure;
					CREATE FUNCTION fail_first_session_audit() RETURNS trigger LANGUAGE plpgsql AS $$
					BEGIN
					  IF NEW.action IN ('auth.session.revoke', 'auth.session.logout', 'auth.session.logout_all')
					     AND nextval('session_audit_failure') = 1 THEN
					    RAISE EXCEPTION 'injected audit failure';
					  END IF;
					  RETURN NEW;
					END $$;
					CREATE TRIGGER fail_first_session_audit BEFORE INSERT ON audit_logs
					FOR EACH ROW EXECUTE FUNCTION fail_first_session_audit()`); err != nil {
					t.Fatal("install disposable audit failure")
				}
				handler := auditHTTPHandler(authz, sessions)
				method, path, action := http.MethodDelete, "/v1/me/sessions/"+target.SessionID, "auth.session.revoke"
				var body []byte
				if operation != "revoke" {
					method, path, action = http.MethodPost, "/v1/auth/sign-out", "auth.session."+operation
					body = []byte(`{}`)
					if operation == "logout_all" {
						body = []byte(`{"all":true}`)
					}
				}
				send := func() *httptest.ResponseRecorder {
					t.Helper()
					req := httptest.NewRequest(method, path, bytes.NewReader(body))
					req.Header.Set("Authorization", "Bearer "+actor.AccessToken)
					req.Header.Set("X-Request-Id", "req_session_audit")
					if body != nil {
						req.Header.Set("Content-Type", "application/json")
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, req)
					return response
				}
				if response := send(); response.Code != http.StatusServiceUnavailable {
					t.Fatalf("injected audit failure returned HTTP %d", response.Code)
				}
				for _, access := range []string{actor.AccessToken, target.AccessToken} {
					if _, active, err := sessions.Introspect(ctx, access, security.DefaultApplicationAudience); err != nil || !active {
						t.Fatal("audit failure changed an active session")
					}
				}
				// Refreshing after the failure proves its credential was not revoked.
				refreshed, err := sessions.RefreshForMember(ctx, target.RefreshToken, "")
				if err != nil {
					t.Fatal("audit failure revoked the target refresh credential")
				}
				target = refreshed
				if response := send(); response.Code != http.StatusOK {
					t.Fatalf("retry after audit recovery returned HTTP %d", response.Code)
				}
				actorActive, targetActive := operation == "revoke", operation == "logout"
				for _, check := range []struct {
					access string
					want   bool
				}{{actor.AccessToken, actorActive}, {target.AccessToken, targetActive}} {
					if _, active, err := sessions.Introspect(ctx, check.access, security.DefaultApplicationAudience); err != nil || active != check.want {
						t.Fatal("session state after retry did not match the requested scope")
					}
				}
				if _, err := sessions.RefreshForMember(ctx, target.RefreshToken, ""); (err == nil) != targetActive {
					t.Fatal("target refresh did not match the requested revocation scope")
				}
				if _, err := sessions.RefreshForMember(ctx, actor.RefreshToken, ""); (err == nil) != actorActive {
					t.Fatal("acting session refresh did not match the requested revocation scope")
				}
				var count int
				var userID, memberID, memberType, actorID, resourceType, resourceID, plane, credential, metadata, chain string
				var unscoped bool
				if err := st.Pool.QueryRow(ctx, `SELECT count(*), min(user_id), coalesce(min(member_id), ''),
					coalesce(min(member_type), ''), min(actor_id), min(resource_type), min(resource_id), min(plane),
					min(credential_type), min(metadata::text), min(owner_chain::text), bool_and(space_id IS NULL AND resource_group_id IS NULL)
					FROM audit_logs WHERE action=$1 AND request_id='req_session_audit'`, action).Scan(
					&count, &userID, &memberID, &memberType, &actorID, &resourceType, &resourceID, &plane, &credential, &metadata, &chain, &unscoped); err != nil {
					t.Fatal("read committed session audit")
				}
				wantType, wantID := "session", target.SessionID
				switch operation {
				case "logout":
					wantID = actor.SessionID
				case "logout_all":
					wantType, wantID = "user", "usr_principal_actor"
				}
				wantMemberType := ""
				if selected {
					wantMemberType = "human"
				}
				if count != 1 || userID != "usr_principal_actor" || actorID != userID || memberID != actorMember || memberType != wantMemberType ||
					resourceType != wantType || resourceID != wantID || plane != "principal" || credential != "user_access_token" || !unscoped || chain != "[]" {
					t.Fatal("session audit did not preserve the account, resource and selected-member context")
				}
				var fields map[string]any
				if json.Unmarshal([]byte(metadata), &fields) != nil || fields["actor_session_id"] != actor.SessionID {
					t.Fatal("session audit omitted the acting session")
				}
				for _, secret := range []string{actor.AccessToken, actor.RefreshToken, target.AccessToken, target.RefreshToken} {
					if strings.Contains(metadata, secret) {
						t.Fatal("session audit disclosed a credential")
					}
				}
				if operation == "revoke" && selected {
					page := decodeAuditPage(t, getAuditHTTP(handler, actor.AccessToken, "/v1/spaces/"+spaceID+"/audit-logs?request_id=req_session_audit"))
					if len(page.Body.Data) != 0 {
						t.Fatal("Space audit exposed account-wide session activity")
					}
				}
			})
		}
	}
}

func TestUserSessionRevocationRechecksCallerAfterConcurrentRevocation(t *testing.T) {
	ctx := context.Background()
	st, authz, member, _, sessions, _ := newPrincipalFixture(t)
	controller, err := sessions.CreateForMember(ctx, "usr_principal_actor", member.ID, nil, "controller", 1)
	if err != nil {
		t.Fatal(err)
	}
	actor, err := sessions.CreateForMember(ctx, "usr_principal_actor", member.ID, nil, "actor", 1)
	if err != nil {
		t.Fatal(err)
	}
	target, err := sessions.CreateForMember(ctx, "usr_principal_actor", member.ID, nil, "target", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		CREATE FUNCTION wait_session_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		  IF NEW.action = 'auth.session.revoke' THEN PERFORM pg_advisory_xact_lock(694231); END IF;
		  RETURN NEW;
		END $$;
		CREATE TRIGGER wait_session_audit BEFORE INSERT ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION wait_session_audit()`); err != nil {
		t.Fatal("install disposable audit synchronization")
	}
	lock, err := st.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal("acquire synchronization connection")
	}
	if _, err := lock.Exec(ctx, `SELECT pg_advisory_lock(694231)`); err != nil {
		lock.Release()
		t.Fatal("acquire synchronization lock")
	}
	held := true
	t.Cleanup(func() {
		if held {
			_, _ = lock.Exec(context.Background(), `SELECT pg_advisory_unlock(694231)`)
		}
		lock.Release()
	})
	handler := auditHTTPHandler(authz, sessions)
	send := func(token, id string) <-chan int {
		result := make(chan int, 1)
		go func() {
			req := httptest.NewRequest(http.MethodDelete, "/v1/me/sessions/"+id, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			result <- response.Code
		}()
		return result
	}
	waiting := func(query string, result <-chan int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case status := <-result:
				t.Fatalf("session request completed before synchronization: HTTP %d", status)
			default:
			}
			var found bool
			if err := st.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
				WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE $1)`, query).Scan(&found); err != nil {
				t.Fatal("check session lock wait")
			}
			if found {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("session request did not reach the expected lock")
	}
	first := send(controller.AccessToken, actor.SessionID)
	waiting("%AppendSecurityEventAudit%", first)
	second := send(actor.AccessToken, target.SessionID)
	waiting("%LockUserForAuthorization%", second)
	if _, err := lock.Exec(ctx, `SELECT pg_advisory_unlock(694231)`); err != nil {
		t.Fatal("release synchronization lock")
	}
	held = false
	if status := <-first; status != http.StatusOK {
		t.Fatalf("controller revocation returned HTTP %d", status)
	}
	if status := <-second; status != http.StatusUnauthorized {
		t.Fatalf("revoked caller's waiting request returned HTTP %d", status)
	}
	if _, active, err := sessions.Introspect(ctx, target.AccessToken, security.DefaultApplicationAudience); err != nil || !active {
		t.Fatal("the revoked caller changed the unrelated target session")
	}
	if _, err := sessions.RefreshForMember(ctx, target.RefreshToken, ""); err != nil {
		t.Fatal("the revoked caller changed the target refresh credential")
	}
	var count int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs
		WHERE action='auth.session.revoke' AND resource_id=$1`, target.SessionID).Scan(&count); err != nil || count != 0 {
		t.Fatal("the rejected request wrote a successful revocation audit")
	}
}

func TestUserSessionRevocationRechecksExpiryAfterTargetLock(t *testing.T) {
	ctx := context.Background()
	st, authz, member, _, sessions, signer := newPrincipalFixture(t)
	actor, err := sessions.CreateForMember(ctx, "usr_principal_actor", member.ID, nil, "actor", 1)
	if err != nil {
		t.Fatal(err)
	}
	target, err := sessions.CreateForMember(ctx, "usr_principal_actor", member.ID, nil, "target", 1)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := sessions.VerifyAccess(ctx, actor.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	claims.ExpiresAt = time.Now().Add(10 * time.Second).Unix()
	shortAccess, err := signer.Sign(claims)
	if err != nil {
		t.Fatal("sign a short-lived test access token")
	}
	locked, release, lockDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	go func() {
		lockDone <- st.InTx(ctx, func(q *db.Queries) error {
			if _, err := q.LockSessionForRefresh(ctx, db.LockSessionForRefreshParams{ID: target.SessionID}); err != nil {
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	select {
	case <-locked:
	case <-lockDone:
		t.Fatal("lock target session")
	}
	handler := auditHTTPHandler(authz, sessions)
	result := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodDelete, "/v1/me/sessions/"+target.SessionID, nil)
		req.Header.Set("Authorization", "Bearer "+shortAccess)
		req.Header.Set("X-Request-Id", "req_expired_session_actor")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		result <- response.Code
	}()
	deadline := time.Now().Add(8 * time.Second)
	waiting := false
	for time.Now().Before(deadline) {
		select {
		case status := <-result:
			t.Fatalf("revocation completed before waiting on the target: HTTP %d", status)
		default:
		}
		if err := st.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%-- name: RevokeUserSession%')`).Scan(&waiting); err != nil {
			t.Fatal("check target session lock wait")
		}
		if waiting {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !waiting {
		t.Fatal("revocation did not wait on the target session")
	}
	if delay := time.Until(time.Unix(claims.ExpiresAt, 0).Add(100 * time.Millisecond)); delay > 0 {
		time.Sleep(delay)
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-lockDone; err != nil {
		t.Fatal("release target session lock")
	}
	if status := <-result; status != http.StatusUnauthorized {
		t.Fatalf("expired caller's waiting request returned HTTP %d", status)
	}
	if _, active, err := sessions.Introspect(ctx, target.AccessToken, security.DefaultApplicationAudience); err != nil || !active {
		t.Fatal("an expired caller revoked the target session")
	}
	if _, err := sessions.RefreshForMember(ctx, target.RefreshToken, ""); err != nil {
		t.Fatal("an expired caller revoked the target refresh credential")
	}
	var count int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE request_id='req_expired_session_actor'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("the expired request committed a successful audit")
	}
}
