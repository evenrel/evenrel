package approval

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/authz/engine"
)

func TestApplicationOwnedAgentWithoutHumanApproverCannotPerformAction(t *testing.T) {
	ctx := t.Context()
	f := newApprovalFixture(t)
	const action = "invoice:approve"
	if _, err := f.store.Pool.Exec(ctx, `
		INSERT INTO permissions (id, key, description, delegable, principal_kinds, agent_approval, risk)
		VALUES ('prm_approval_invoice', $1, 'Approve invoices', true, '["human","agent","application"]', 'required', 'critical')
	`, action); err != nil {
		t.Fatal(err)
	}
	// A new Space snapshots its administrator's assignment rights from the
	// current permission catalog. The fixture's Space predates invoice:approve.
	space, owner, err := f.authz.CreateSpace(ctx, "usr_approval_owner", "Application approvals", "application-approvals")
	if err != nil {
		t.Fatal(err)
	}
	grant := func(target string, permissions ...string) {
		t.Helper()
		if _, err := f.authz.CreateInlineGrant(ctx, owner.ID, space.ID, target, permissions, "space", space.ID); err != nil {
			t.Fatal(err)
		}
	}
	grant(owner.ID, "auth.applications:manage", action)
	apps := application.Service{Store: f.store, Authorization: f.authz}
	app, err := apps.Register(ctx, owner.ID, application.RegisterInput{
		SpaceID: space.ID, Name: "Invoice worker", ManifestPermissions: []string{action},
	})
	if err != nil {
		t.Fatal(err)
	}
	installation, err := apps.InstallSpace(ctx, owner.ID, app.ID, space.ID)
	if err != nil {
		t.Fatal(err)
	}
	agents := agent.Service{Store: f.store}
	ownerID := installation.MemberID
	deadline := time.Now().UTC().Add(time.Hour)
	for _, name := range []string{"Invoice parent", "Invoice child"} {
		created, _, err := agents.Create(ctx, agent.CreateInput{OwnerMemberID: ownerID, Name: name, ExpiresAt: deadline})
		if err != nil {
			t.Fatal(err)
		}
		grant(created.ID, action)
		ownerID, deadline = created.ID, created.ExpiresAt
		resource := Resource{Type: "invoice", ID: "inv_unassigned", SpaceID: space.ID}
		check := authorization.CheckRequest{MemberID: created.ID, Permission: action, ResourceSpace: space.ID}
		assertDenied := func() {
			t.Helper()
			result, _, err := f.authz.CheckBusiness(ctx, check, resource.Type, resource.ID)
			if err != nil || result.Effect != engine.Deny || result.Code != "APPROVAL_REQUIRED" {
				t.Fatalf("application-owned Agent without an approver returned %q, error %v", result.Code, err)
			}
		}
		assertDenied()
		digest := sha256.Sum256([]byte(resource.ID))
		request, err := f.service.CreateBusiness(ctx, "key_approval_test", created.ID, action, resource, digest[:], "")
		if approvalCode(err) != "APPROVAL_REQUIRED" || request.ID != "" {
			t.Fatalf("an application with no configured human approver received an approval request, error %v", err)
		}
		assertDenied()
		var requests, writes int
		if err := f.store.Pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM approval_requests WHERE agent_member_id = $1),
			(SELECT count(*) FROM audit_logs WHERE member_id = $1 AND action IN ('approval.create','approval.consume'))`, created.ID).
			Scan(&requests, &writes); err != nil || requests != 0 || writes != 0 {
			t.Fatalf("unassigned approval requests=%d audit writes=%d error=%v", requests, writes, err)
		}
	}
}

func TestExpiredPendingBusinessRequestCannotBeDecidedOrConsumed(t *testing.T) {
	ctx := t.Context()
	f := newApprovalFixture(t)
	resource := f.resource("inv_pending_limit")
	digest := sha256.Sum256([]byte(resource.ID))
	create := func() Request {
		t.Helper()
		request, err := f.service.CreateBusiness(ctx, "key_approval_test", f.agentID, "auth.bindings:manage", resource, digest[:], "")
		if err != nil || request.ID == "" || request.Status != "pending" {
			t.Fatalf("pending approval creation failed, error %v", err)
		}
		return request
	}
	original := create()
	if life := original.ExpiresAt.Sub(original.CreatedAt); life < 24*time.Hour-time.Minute || life > 24*time.Hour+time.Minute {
		t.Fatalf("pending request lifetime = %s, want 24 hours", life)
	}
	// Move just this disposable row past its inbox deadline. This is distinct
	// from the shorter window that starts only once a person approves it.
	if _, err := f.store.Pool.Exec(ctx, `UPDATE approval_requests SET created_at = now() - interval '24 hours 1 second',
		expires_at = now() - interval '1 second' WHERE id = $1`, original.ID); err != nil {
		t.Fatal(err)
	}
	const user = "usr_approval_owner"
	if items, err := f.service.ListForUser(ctx, user); err != nil || len(items) != 0 {
		t.Fatalf("expired inbox request count=%d error=%v", len(items), err)
	}
	for _, operation := range []string{"approvals.approve", "approvals.reject"} {
		proof := f.stepUpContext(t, original.ID, operation)
		if _, err := f.service.Decide(proof, user, original.ID, operation == "approvals.approve"); approvalCode(err) != "CONFLICT" {
			t.Fatalf("%s on an expired pending request returned %v", operation, err)
		}
	}
	decision, _, err := f.authz.CheckBusiness(ctx, f.check(resource.ID), resource.Type, resource.ID)
	if err != nil || decision.Effect != engine.Deny || decision.Code != "APPROVAL_REQUIRED" {
		t.Fatalf("expired pending request returned %s, error %v", decision.Code, err)
	}
	var untouched bool
	if err := f.store.Pool.QueryRow(ctx, `SELECT status = 'pending' AND decided_at IS NULL
		AND approved_expires_at IS NULL AND consumed_at IS NULL FROM approval_requests WHERE id = $1`, original.ID).
		Scan(&untouched); err != nil || !untouched {
		t.Fatalf("the expired pending request was modified, error %v", err)
	}
	replacement := create()
	items, err := f.service.ListForUser(ctx, user)
	if err != nil || replacement.ID == original.ID || len(items) != 1 || items[0].ID != replacement.ID {
		t.Fatalf("expected only a fresh replacement in the inbox, error %v", err)
	}
}
