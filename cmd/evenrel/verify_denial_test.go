package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const denialInput = `{
	"audit_token":"audit.token.signature","application_id":"app_demo","member_id":"mem_child",
	"request_id":"req_business","action":"invoice:read","resource":{"type":"invoice","id":"inv_private","group_id":"grp_demo"},
	"decision":{"decision":"deny","deny_code":"SCOPE_OUT_OF_BOUNDS","decision_id":"dec_denied","policy_version":"42"}
}`

const denialEvent = `{
	"id":"aud_audit","occurred_at":"2026-12-01T01:00:00Z","plane":"server","credential_type":"application",
	"actor_type":"application","actor_id":"key_demo","action":"authz.check","outcome":"deny","request_id":"req_business",
	"space_id":"spc_demo","resource_group_id":"grp_demo","resource_type":"invoice","resource_id":"inv_private",
	"application_id":"app_demo","member_id":"mem_child","member_type":"agent","permission_key":"invoice:read",
	"decision_id":"dec_denied","deny_code":"SCOPE_OUT_OF_BOUNDS","policy_version":42,
	"owner_chain":[{"member_id":"mem_parent","member_type":"agent","space_id":"spc_demo"},{"member_id":"mem_owner","member_type":"human","space_id":"spc_demo"}],
	"metadata":{"owner_chain_complete":true}
}`

func runDenialCheck(t *testing.T, principal, input, wantCheck string) {
	t.Helper()
	cmd := verifyCommand()
	cmd.SetArgs([]string{"authz-denial", "--json", "--principal-origin", principal, "--space-id", "spc_demo"})
	cmd.SetIn(strings.NewReader(input))
	var out, diagnostics bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&diagnostics)
	err := cmd.ExecuteContext(t.Context())
	var report struct {
		Scope, Decision, Transport string
		Checks                     map[string]string
		Error                      struct {
			Code    string
			Details map[string]string
		}
	}
	if json.Unmarshal(out.Bytes(), &report) != nil {
		t.Fatal("invalid verification JSON")
	}
	for _, raw := range []string{"audit.token.signature", "private-response-detail", "inv_private", "mem_child", "key_demo", "dec_denied"} {
		if strings.Contains(out.String(), raw) || strings.Contains(diagnostics.String(), raw) {
			t.Fatal("verification returned a credential, raw evidence or untrusted response")
		}
	}
	if wantCheck == "" {
		if err != nil || report.Scope != "authz_denial" || report.Decision != "deny" || report.Transport != "not_recorded" ||
			len(report.Checks) != 3 || report.Error.Code != "" {
			t.Fatalf("expected verified denial, got %v", err)
		}
		return
	}
	if err == nil || report.Error.Code == "" || report.Error.Details["check"] != wantCheck ||
		report.Error.Details["next_step"] == "" || report.Error.Details["docs"] != "https://github.com/evenrel/evenrel#verify-a-checkout" ||
		len(report.Checks) != 0 {
		t.Fatalf("expected failure at %s, got %v", wantCheck, err)
	}
}

func TestVerifyDenialRejectsUnverifiableInputBeforeSending(t *testing.T) {
	listener := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("invalid evidence reached a listener")
	}))
	defer listener.Close()
	runDenialCheck(t, listener.URL+"/path", denialInput, "input")
	for _, raw := range []string{"", "null", "[]", denialInput + "{}", denialInput + strings.Repeat(" ", 64<<10),
		strings.Replace(denialInput, "audit.token.signature", "invalid", 1),
		strings.Replace(denialInput, "inv_private", "inv_\xff", 1),
		strings.Replace(denialInput, `"application_id"`, `"source":"sdk","application_id"`, 1),
		strings.Replace(denialInput, `"audit_token"`, `"AUDIT_TOKEN":"other.token.signature","audit_token"`, 1),
		strings.Replace(denialInput, `"decision":"deny"`, `"decision":"allow","DECISION":"deny"`, 1)} {
		runDenialCheck(t, listener.URL, raw, "input")
	}
	for _, tc := range []struct{ old, new, check string }{
		{"deny\"", "allow\"", "decision"}, {"SCOPE_OUT_OF_BOUNDS", "", "decision"},
		{"dec_denied", "missing", "decision"}, {"42", "0", "decision"}, {"42", "042", "decision"},
		{"app_demo", "", "context"}, {"mem_child", "", "context"}, {"invoice:read", "", "context"},
		{"inv_private", "", "context"}, {`"group_id"`, `"space_id":"spc_other","group_id"`, "context"},
		{`"group_id"`, `"owner_member_id":"mem_owner","group_id"`, "context"},
	} {
		runDenialCheck(t, listener.URL, strings.Replace(denialInput, tc.old, tc.new, 1), tc.check)
	}
}

func TestVerifyDenialRequiresOneMatchingServerEvent(t *testing.T) {
	const owners = `[{"member_id":"mem_parent","member_type":"agent","space_id":"spc_demo"},{"member_id":"mem_owner","member_type":"human","space_id":"spc_demo"}]`
	const success = `{"data":[` + denialEvent + `]}`
	for _, tc := range []struct{ name, old, new, want string }{
		{"valid", "", "", ""},
		{"human", `"member_type":"agent"`, `"member_type":"human"`, ""},
		{"application-owner", "human", "application", ""},
		{"missing", denialEvent, "", "denial_audit"},
		{"multiple", denialEvent, denialEvent + "," + denialEvent, "denial_audit"},
		{"cursor", `"data"`, `"next_cursor":"next","data"`, "denial_audit"},
		{"partial-error", `"data"`, `"error":{},"data"`, "denial_audit"},
		{"duplicate", `"outcome"`, `"outcome":"allow","OUTCOME"`, "denial_audit"},
		{"credential", "aud_audit", "aud_audit.token.signature", "denial_audit"},
		{"explain", "authz.check", "authz.explain", "denial_audit"},
		{"business", "application", "application_api_key", "denial_audit"},
		{"plane", "server", "principal", "denial_audit"},
		{"actor", "key_demo", "", "denial_audit"},
		{"outcome", `"deny"`, `"allow"`, "denial_audit"},
		{"redirect", "", "", "denial_audit"}, {"forbidden", "", "", "denial_audit"}, {"unavailable", "", "", "denial_audit"},
		{"decision", "dec_denied", "dec_other", "decision_match"},
		{"request", "req_business", "req_other", "decision_match"},
		{"space", "spc_demo", "spc_other", "decision_match"},
		{"member", "mem_child", "mem_other", "decision_match"},
		{"app", "app_demo", "app_other", "decision_match"},
		{"action", "invoice:read", "invoice:approve", "decision_match"},
		{"type", `"invoice"`, `"document"`, "decision_match"},
		{"resource", "inv_private", "inv_other", "decision_match"},
		{"group", "grp_demo", "grp_other", "decision_match"},
		{"reason", "SCOPE_OUT_OF_BOUNDS", "PERMISSION_DENIED", "decision_match"},
		{"version", ":42", ":43", "decision_match"},
		{"incomplete", "true", "false", "owner_chain"},
		{"chain-missing", owners, "null", "owner_chain"},
		{"chain-truncated", owners, "[]", "owner_chain"},
		{"cycle", "mem_owner", "mem_child", "owner_chain"},
		{"duplicate-owner", "mem_owner", "mem_parent", "owner_chain"},
		{"orphan", "human", "agent", "owner_chain"},
		{"wrong-owner-space", `"human","space_id":"spc_demo"`, `"human","space_id":"spc_other"`, "owner_chain"},
		{"extra-owner", `"member_type":"agent"`, `"member_type":"human"`, "owner_chain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			body := strings.Replace(success, tc.old, tc.new, 1)
			if tc.name == "human" {
				body = strings.Replace(body, owners, "[]", 1)
			}
			if body == success && tc.old != "" {
				t.Fatal("invalid variant")
			}
			listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if calls.Add(1) != 1 || r.Method != http.MethodGet || r.URL.Path != "/v1/spaces/spc_demo/audit-logs" ||
					q.Get("action") != "authz.check" || q.Get("decision_id") != "dec_denied" || q.Get("limit") != "2" || len(q) != 3 ||
					r.Header.Get("Authorization") != "Bearer audit.token.signature" || r.Header.Get("X-Request-Id") == "" {
					t.Error("unexpected audit request or replay")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-Id", r.Header.Get("X-Request-Id"))
				switch tc.name {
				case "redirect":
					http.Redirect(w, r, "/untrusted", http.StatusTemporaryRedirect)
				case "forbidden":
					http.Error(w, "private-response-detail", http.StatusForbidden)
				case "unavailable":
					http.Error(w, "private-response-detail", http.StatusServiceUnavailable)
				default:
					_, _ = w.Write([]byte(body))
				}
			}))
			defer listener.Close()
			runDenialCheck(t, listener.URL, denialInput, tc.want)
			if calls.Load() != 1 {
				t.Fatal("expected exactly one audit lookup")
			}
		})
	}
}
