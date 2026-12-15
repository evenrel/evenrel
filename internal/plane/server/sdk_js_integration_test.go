//go:build jssdk

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/agent"
	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/security"
)

func TestJavaScriptSDKUsesLiveDecisionsAcrossOutageAndRevocation(t *testing.T) {
	script := filepath.Join("..", "..", "..", "sdk", "js", "test", "live.mjs")
	for _, runtime := range []string{"node", "bun"} {
		t.Run(runtime, func(t *testing.T) {
			testSDKLiveDecisions(t, runtime, script)
		})
	}
}

func TestJavaScriptSDKAuthorizationExamples(t *testing.T) {
	ctx := t.Context()
	st, authz, owner, spaceID, key, sessions := newServerFixture(t)
	apps := &application.Service{Store: st, HMACKeys: [][]byte{[]byte(strings.Repeat("s", 32))}}
	agents := &agent.Service{Store: st}
	handler := sdkAPI(&API{Applications: apps, Authorization: authz, Sessions: sessions, Agents: agents})
	server := sdkServer(t, sessions, handler.ServeHTTP)
	const audience = "server-test-client"
	run := func(t *testing.T, script string, input map[string]any, status int) []byte {
		t.Helper()
		input["config"] = map[string]string{
			"issuer": sessions.Signer.Issuer(), "serverURL": server.URL, "clientId": audience,
			"apiKey": key, "jwksURL": server.URL + "/.well-known/jwks.json",
		}
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "..", "examples", script+".mjs"))
		cmd.Stdin = bytes.NewReader(raw)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != status {
			t.Fatalf("%s expected exit code %d, got %v", script, status, err)
		}
		for _, credential := range []string{key, input["token"].(string)} {
			if bytes.Contains(out, []byte(credential)) || strings.Contains(stderr.String(), credential) {
				t.Fatal("example exposed a credential")
			}
		}
		return out
	}
	issued, err := sessions.CreateForMember(ctx, "usr_server_actor", owner.ID, nil, "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := sessions.Signer.Verify(issued.AccessToken, time.Now(), security.DefaultApplicationAudience)
	if err != nil {
		t.Fatal(err)
	}
	claims.Audience = audience
	human, err := sessions.Signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("multi-tenant-saas", func(t *testing.T) {
		if _, err := st.Pool.Exec(ctx, "INSERT INTO spaces (id,name,slug) VALUES ('spc_other','Other','other')"); err != nil {
			t.Fatal(err)
		}
		out := run(t, "multi-tenant-saas", map[string]any{"token": human, "spaceIds": []string{spaceID, "spc_other"}}, 2)
		var decisions []CheckDecision
		if json.Unmarshal(out, &decisions) != nil || len(decisions) != 2 || decisions[0].Decision != "allow" ||
			decisions[1].Decision != "deny" || decisions[1].DenyCode != "KEY_SCOPE_EXCLUDED" {
			t.Fatal("the example failed to isolate tenant decisions")
		}
	})
	t.Run("ai-agent-authorization", func(t *testing.T) {
		created, _, err := agents.Create(ctx, agent.CreateInput{
			OwnerMemberID: owner.ID, CreatedByUser: "usr_server_actor", Name: "invoice-agent",
			ExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool.Exec(ctx, `INSERT INTO permissions (id, key, description, delegable, principal_kinds, agent_approval, risk)
		VALUES ('prm_example', 'invoice:approve', 'Approve invoices', true, '["human","agent","application"]', 'required', 'critical')`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool.Exec(ctx, `INSERT INTO authorization_grants (id, space_id, permission_keys, grantee_member_id, scope, anchor_space_id, granted_by)
		SELECT 'grt_example_' || id, $1, '["invoice:approve"]'::jsonb, id, 'space', $1, $2
		FROM unnest($3::text[]) AS id`, spaceID, owner.ID, []string{owner.ID, created.ID}); err != nil {
			t.Fatal(err)
		}
		access, err := sessions.CreateAgentAccess(ctx, created.ID, spaceID, audience)
		if err != nil {
			t.Fatal(err)
		}
		input := map[string]any{"token": access.AccessToken, "spaceId": spaceID, "invoiceId": "inv_one"}
		out := run(t, "ai-agent-authorization", input, 2)
		var decision CheckDecision
		if json.Unmarshal(out, &decision) != nil || decision.Decision != "deny" || decision.DenyCode != "APPROVAL_REQUIRED" {
			t.Fatal("agent example failed to honor required human approval")
		}
		input["token"] = human
		if out := run(t, "ai-agent-authorization", input, 1); len(out) != 0 {
			t.Fatal("human credentials returned an Agent decision")
		}
	})
}
