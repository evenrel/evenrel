package principal

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/db"
)

func TestMemberBindingExpiryIsBoundToStepUpAndAudit(t *testing.T) {
	ctx := t.Context()
	f, op := newMemberIdentityOperation(t, "human", "binding_create")
	const userID = "usr_member_recipient"
	body := op.body.(map[string]any)
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Add(123400 * time.Microsecond)
	timestamp := expires.AddDate(1, 0, 0).Format("2006-01-02T15:04:05")
	for name, invalid := range map[string]string{
		"excess_precision":       expires.Add(time.Nanosecond).Format(time.RFC3339Nano),
		"already_expired":        time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond).Format(time.RFC3339Nano),
		"invalid_offset_hours":   timestamp + "+24:00",
		"invalid_offset_minutes": timestamp + "+01:60",
	} {
		t.Run(name, func(t *testing.T) {
			body["expires_at"] = invalid
			response := memberIdentityRequest(t, ctx, f, op)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "VALIDATION_FAILED") {
				t.Fatalf("expected validation failure: status=%d", response.Code)
			}
		})
	}
	wireExpiry := expires.In(time.FixedZone("employee", 8*60*60)).Format("2006-01-02T15:04:05.000000Z07:00")
	body["expires_at"] = wireExpiry
	response := memberIdentityRequest(t, ctx, f, op)
	if !strings.Contains(response.Body.String(), "STEP_UP_REQUIRED") {
		t.Fatalf("unlimited proof accepted for a limited binding: status=%d", response.Code)
	}
	seedStepUpProof(t, f.store, f.sessionID, op.action, map[string]any{
		"space_id": f.spaceID, "member_id": f.holderID, "user_id": userID, "expires_at": wireExpiry,
	})
	body["expires_at"] = expires.Add(time.Microsecond)
	if changed := memberIdentityRequest(t, ctx, f, op); !strings.Contains(changed.Body.String(), "STEP_UP_REQUIRED") {
		t.Fatalf("proof accepted for a different expiry: status=%d", changed.Code)
	}
	body["expires_at"] = wireExpiry
	response = memberIdentityRequest(t, ctx, f, op)
	if response.Code != http.StatusOK {
		t.Fatalf("could not bind until the approved expiry: status=%d", response.Code)
	}
	bindings, err := f.authz.ListBindings(ctx, f.ownerID, f.spaceID, f.holderID)
	if err != nil || len(bindings) != 1 || bindings[0].ExpiresAt != expires.Format(time.RFC3339Nano) {
		t.Fatalf("binding listing did not retain the exact UTC expiry: %v", err)
	}
	var audited string
	if err := f.store.Pool.QueryRow(ctx, `SELECT metadata->>'expires_at' FROM audit_logs
		WHERE action='member.binding.create' AND resource_id=$1 AND request_id='req_member_identity'`, f.holderID).Scan(&audited); err != nil || audited != bindings[0].ExpiresAt {
		t.Fatalf("audit did not retain the binding expiry: %v", err)
	}
}

func TestMemberBindingExpiryUsesTimeAfterLock(t *testing.T) {
	for _, expiring := range []string{"existing_binding", "requested_binding"} {
		t.Run(expiring, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			f, op := newMemberIdentityOperation(t, "human", "binding_create")
			const userID = "usr_member_recipient"
			expires := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
			if expiring == "existing_binding" {
				if err := f.authz.BindUserUntil(ctx, f.ownerID, f.spaceID, f.holderID, userID, &expires); err != nil {
					t.Fatal(err)
				}
			} else {
				op.body.(map[string]any)["expires_at"] = expires
				seedStepUpProof(t, f.store, f.sessionID, op.action, map[string]any{
					"space_id": f.spaceID, "member_id": f.holderID, "user_id": userID, "expires_at": expires,
				})
			}
			barrier, err := f.store.BeginIdempotency(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = barrier.Rollback(context.Background()) })
			if err := f.store.InTx(barrier.Context(ctx), func(q *db.Queries) error {
				_, err := q.LockSpaceForAuthorization(ctx, db.LockSpaceForAuthorizationParams{ID: f.spaceID})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				res := memberIdentityRequest(t, ctx, f, op)
				if expiring == "requested_binding" && res.Code == http.StatusBadRequest && strings.Contains(res.Body.String(), "VALIDATION_FAILED") ||
					expiring == "existing_binding" && res.Code == http.StatusOK {
					done <- nil
				} else {
					done <- fmt.Errorf("unexpected binding HTTP status %d", res.Code)
				}
			}()
			waitForGrantIdentityLock(t, ctx, f.store, done)
			time.Sleep(time.Until(expires))
			if expiring == "existing_binding" {
				// The application and the database container can have different clocks.
				if _, err := f.store.Pool.Exec(ctx, "SELECT pg_sleep_until($1::timestamptz)", expires); err != nil {
					t.Fatal(err)
				}
				var denied *apierr.Error
				if _, err := f.authz.GetMemberForUser(ctx, userID, f.spaceID); !errors.As(err, &denied) || denied.Code != "PERMISSION_DENIED" {
					t.Fatalf("expired binding lookup returned %v", err)
				}
				// The request transaction began before expiration and is still holding the Space lock.
				if err := f.store.InTx(barrier.Context(ctx), func(q *db.Queries) error {
					_, err := f.authz.GetMemberForUserTx(ctx, q, userID, f.spaceID)
					if !errors.As(err, &denied) || denied.Code != "PERMISSION_DENIED" {
						return fmt.Errorf("expired binding in open transaction returned %v", err)
					}
					all, err := q.ListMembersForUser(ctx, db.ListMembersForUserParams{UserID: userID})
					if err != nil {
						return err
					}
					humans, err := q.ListMembersForUserByType(ctx, db.ListMembersForUserByTypeParams{UserID: userID, MemberType: "human"})
					if err != nil {
						return err
					}
					if len(all) != 0 || len(humans) != 0 {
						return errors.New("expired binding remained visible in member lists")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if err := barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if expiring == "requested_binding" {
				bindings, err := f.authz.ListBindings(ctx, f.ownerID, f.spaceID, f.holderID)
				if err != nil || len(bindings) != 0 {
					t.Fatalf("expired request left a binding: %v", err)
				}
			}
		})
	}
}
