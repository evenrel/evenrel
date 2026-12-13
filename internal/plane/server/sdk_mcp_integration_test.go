package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/approval"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/stepup"
)

func TestGoMCPToolRequiresLivePermissionAndHumanApproval(t *testing.T) {
	ctx := t.Context()
	binary := buildSDKConsumer(t, "./mcp/testdata/live")
	st, authz, owner, spaceID, key, sessions := newServerFixture(t)
	agents := &agent.Service{Store: st}
	created, _, err := agents.Create(ctx, agent.CreateInput{
		OwnerMemberID: owner.ID, CreatedByUser: "usr_server_actor", Name: "invoice-agent",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO permissions (id, key, description, delegable, principal_kinds, agent_approval, risk)
		VALUES ('prm_mcp_invoice', 'invoice:approve', 'Approve invoices', true, '["human","agent","application"]', 'required', 'critical')
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO authorization_grants (id, space_id, permission_keys, grantee_member_id, scope, anchor_space_id, granted_by)
		SELECT 'grt_mcp_' || id, $1, '["invoice:approve"]'::jsonb, id, 'space', $1, $2
		FROM unnest($3::text[]) AS id
	`, spaceID, owner.ID, []string{owner.ID, created.ID}); err != nil {
		t.Fatal(err)
	}
	approvals := &approval.Service{Store: st, Authorization: authz, StepUp: sessions}
	apps := &application.Service{Store: st, HMACKeys: [][]byte{[]byte(strings.Repeat("s", 32))}}
	live := sdkAPI(&API{Applications: apps, Authorization: authz, Sessions: sessions, Agents: agents, Approvals: approvals})
	unavailable := sdkAPI(&API{Applications: apps, Sessions: sessions})
	const audience = "server-test-client"
	access, err := sessions.CreateAgentAccess(ctx, created.ID, spaceID, audience)
	if err != nil {
		t.Fatal(err)
	}
	approve := func(ctx context.Context) error {
		var id string
		if err := st.Pool.QueryRow(ctx, `SELECT id FROM approval_requests WHERE status = 'pending'
			AND agent_member_id = $1 AND permission_key = 'invoice:approve' AND resource_id = 'inv_one'`, created.ID).Scan(&id); err != nil {
			return err
		}
		tokens, err := sessions.CreateForMember(ctx, "usr_server_actor", owner.ID, nil, "test", 1)
		if err != nil {
			return err
		}
		digest, err := stepup.DigestValue(map[string]any{"approval_id": id})
		if err != nil {
			return err
		}
		if _, err := st.Pool.Exec(ctx, `
			UPDATE sessions SET step_up_operation = 'approvals.approve', step_up_digest = $2,
				step_up_method = 'totp', step_up_expires_at = now() + interval '5 minutes'
			WHERE id = $1`, tokens.SessionID, digest); err != nil {
			return err
		}
		proof := session.WithStepUpRequirement(ctx, session.StepUpRequirement{
			SessionID: tokens.SessionID, Operation: "approvals.approve", Digest: digest,
		})
		_, err = approvals.Decide(proof, "usr_server_actor", id, true)
		return err
	}
	var checks, creates atomic.Int32
	server := sdkServer(t, sessions, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/server/v1/authz/check":
			switch checks.Add(1) {
			case 1:
				unavailable.ServeHTTP(w, r)
				return
			case 5:
				if err := approve(r.Context()); err != nil {
					t.Error(err)
				}
			case 6:
				if err := agents.Stop(r.Context(), owner.ID, created.ID); err != nil {
					t.Error(err)
				}
			}
		case "/server/v1/approvals":
			if creates.Add(1) == 1 {
				unavailable.ServeHTTP(w, r)
				return
			}
		}
		live.ServeHTTP(w, r)
	})
	id := runSDKConsumer(t, binary, map[string]string{
		"Issuer": sessions.Signer.Issuer(), "Endpoint": server.URL, "ClientID": audience,
		"SpaceID": spaceID, "Token": access.AccessToken, "APIKey": key,
	})
	if checks.Load() != 6 || creates.Load() != 2 {
		t.Fatalf("checks=%d, approval creates=%d", checks.Load(), creates.Load())
	}
	var digest []byte
	var total, consumed int
	if err := st.Pool.QueryRow(ctx, `SELECT request_digest,
		(SELECT count(*) FROM approval_requests WHERE agent_member_id=$2),
		(SELECT count(*) FROM audit_logs WHERE resource_id=$1 AND action='approval.consume')
		FROM approval_requests WHERE id=$1 AND agent_member_id=$2 AND status='consumed'
		AND resource_space_id=$3 AND resource_id='inv_one' AND permission_key='invoice:approve'`,
		id, created.ID, spaceID).Scan(&digest, &total, &consumed); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(`{"tool":"invoices.approve","arguments":{"invoice_id":"inv_one"}}`))
	if !bytes.Equal(digest, want[:]) || total != 1 || consumed != 1 {
		t.Fatalf("expected one consumed approval and one matching audit event, approvals=%d events=%d", total, consumed)
	}
}
