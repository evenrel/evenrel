package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func invoiceReadCLI(t *testing.T, business, principal, space, invoice, access, audit string) func(string) {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "evenrel.exe")
	if err := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, ".").Run(); err != nil {
		t.Fatalf("build invoice verification CLI: %v", err)
	}
	input, err := json.Marshal(map[string]string{"access_token": access, "audit_token": audit})
	if err != nil {
		t.Fatal("encode verification credentials")
	}
	return func(wantFailure string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, "verify", "invoice-read", "--json", "--invoice-origin", business,
			"--principal-origin", principal, "--space-id", space, "--invoice-id", invoice, "--denied-invoice-id", "inv_other")
		cmd.Stdin = bytes.NewReader(input)
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		output, err := cmd.Output()
		for _, raw := range []string{access, audit} {
			if bytes.Contains(output, []byte(raw)) || bytes.Contains(diagnostics.Bytes(), []byte(raw)) {
				t.Fatal("verification CLI exposed credentials")
			}
		}
		var result struct {
			Scope  string
			Checks map[string]string
			Error  struct {
				Code    string
				Details map[string]string
			}
		}
		if json.Unmarshal(output, &result) != nil {
			t.Fatal("verification CLI did not return JSON")
		}
		if wantFailure != "" {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || result.Error.Code != wantFailure ||
				result.Error.Details["check"] != "authorized_read" || result.Error.Details["next_step"] == "" || len(result.Checks) != 0 {
				t.Fatalf("verification CLI did not fail at authorized_read with %s", wantFailure)
			}
			return
		}
		if err != nil || result.Scope != "invoice_read" || len(result.Checks) != 5 || diagnostics.Len() != 0 {
			t.Fatalf("verification CLI failed: code=%s check=%s", result.Error.Code, result.Error.Details["check"])
		}
		for _, check := range []string{"anonymous_rejected", "authorized_read", "out_of_scope_rejected", "denial_audit", "read_audit"} {
			if result.Checks[check] != "passed" {
				t.Fatalf("missing successful check %s", check)
			}
		}
	}
}

const verifyTokenInput = `{"access_token":"business.token.signature","audit_token":"audit.token.signature"}`

func runInvoiceCheck(t *testing.T, business, principal, input string, wantCheck string) {
	t.Helper()
	cmd := verifyCommand()
	cmd.SetArgs([]string{"invoice-read", "--json", "--invoice-origin", business, "--principal-origin", principal,
		"--space-id", "spc_demo", "--invoice-id", "inv_delegated", "--denied-invoice-id", "inv_other"})
	cmd.SetIn(strings.NewReader(input))
	var out, diagnostics bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&diagnostics)
	err := cmd.ExecuteContext(t.Context())
	var report struct {
		Scope string
		Error struct {
			Code    string
			Details map[string]string
		}
	}
	if json.Unmarshal(out.Bytes(), &report) != nil {
		t.Fatal("missing verification JSON")
	}
	for _, raw := range []string{"business.token.signature", "audit.token.signature", "private-response-detail"} {
		if strings.Contains(out.String(), raw) || strings.Contains(diagnostics.String(), raw) {
			t.Fatal("verification leaked a credential or untrusted response")
		}
	}
	if wantCheck == "" {
		if err != nil || report.Scope != "invoice_read" {
			t.Fatalf("expected invoice check to pass, got %v", err)
		}
		return
	}
	if err == nil || report.Error.Code == "" || report.Error.Details["check"] != wantCheck ||
		report.Error.Details["next_step"] == "" || report.Error.Details["docs"] != "https://github.com/evenrel/evenrel#verify-a-checkout" {
		t.Fatalf("expected failure at %s, got %v", wantCheck, err)
	}
}

func TestVerifyInvoiceReadRejectsUnsafeConfigurationBeforeSending(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("invalid verification input reached a listener")
	}))
	defer server.Close()
	for _, origin := range []string{"", "http://app.example.test", "http://localhost", "https://user@app.example.test",
		server.URL + "/invoices", server.URL + "/%2F", server.URL + "?query", server.URL + "#fragment", "https:///"} {
		runInvoiceCheck(t, server.URL, origin, verifyTokenInput, "input")
		runInvoiceCheck(t, origin, server.URL, verifyTokenInput, "input")
	}
	for _, raw := range []string{"", "{}", verifyTokenInput + "{}", verifyTokenInput + strings.Repeat(" ", 64<<10),
		`{"access_token":"business.token.signature","audit_token":"business.token.signature"}`,
		`{"access_token":"invalid","audit_token":"audit.token.signature"}`,
		`{"access_token":"business.token.signature","audit_token":"audit.token.signature","unexpected":true}`} {
		runInvoiceCheck(t, server.URL, server.URL, raw, "credentials")
	}
}

func TestVerifyInvoiceReadChecksBothOriginsAndDenialEvidence(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"valid", ""}, {"anonymous-data", "anonymous_rejected"}, {"redirect", "authorized_read"},
		{"bad-shape", "authorized_read"}, {"wrong-space", "authorized_read"}, {"oversized", "authorized_read"},
		{"no-decision", "authorized_read"}, {"credential", "authorized_read"}, {"unavailable", "authorized_read"},
		{"not-forbidden", "out_of_scope_rejected"}, {"data-on-denial", "out_of_scope_rejected"},
		{"no-audit", "denial_audit"}, {"wrong-id", "denial_audit"}, {"wrong-resource", "denial_audit"},
		{"different-request", "denial_audit"}, {"same-group", "denial_audit"}, {"wrong-code", "denial_audit"},
		{"unexpected-page", "denial_audit"}, {"audit-redirect", "denial_audit"},
		{"late-receipt", ""}, {"wrong-member", "read_audit"}, {"wrong-application", "read_audit"},
		{"wrong-receipt-id", "read_audit"}, {"wrong-outcome", "read_audit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var allowedRequest, deniedRequest atomic.Value
			var reads, receipts atomic.Int32
			sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("verification followed a redirect")
			}))
			defer sink.Close()
			business := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rid := r.Header.Get("X-Request-Id")
				if rid == "" || r.Method != http.MethodGet {
					t.Error("expected a read-only request with a correlation ID")
				}
				w.Header().Set("X-Request-Id", rid)
				w.Header().Set("Content-Type", "application/json")
				if r.Header.Get("Authorization") == "" {
					w.WriteHeader(http.StatusUnauthorized)
					data := ""
					if tc.name == "anonymous-data" {
						data = `"data":{},`
					}
					_, _ = fmt.Fprintf(w, `{%s"error":{"code":"INVALID_TOKEN","request_id":%q}}`, data, rid)
					return
				}
				if r.Header.Get("Authorization") != "Bearer business.token.signature" {
					t.Error("unexpected business credential")
				}
				if r.URL.Path == "/invoices/inv_other" {
					deniedRequest.Store(rid)
					if tc.name != "not-forbidden" {
						w.WriteHeader(http.StatusForbidden)
					}
					data := ""
					if tc.name == "data-on-denial" {
						data = `"data":{},`
					}
					_, _ = fmt.Fprintf(w, `{%s"error":{"code":"SCOPE_OUT_OF_BOUNDS","request_id":%q,"details":{"decision_id":"dec_denied"}}}`, data, rid)
					return
				}
				if r.URL.Path != "/invoices/inv_delegated" {
					t.Error("unexpected invoice path")
				}
				allowedRequest.Store(rid)
				reads.Add(1)
				w.Header().Set("X-Auth-Decision-Id", "dec_allowed")
				space := "spc_demo"
				switch tc.name {
				case "redirect":
					http.Redirect(w, r, sink.URL, http.StatusTemporaryRedirect)
					return
				case "no-decision":
					w.Header().Del("X-Auth-Decision-Id")
				case "unavailable":
					http.Error(w, "private-response-detail", http.StatusServiceUnavailable)
					return
				case "bad-shape":
					_, _ = w.Write([]byte("private-response-detail"))
					return
				case "oversized":
					_, _ = w.Write(bytes.Repeat([]byte(" "), 1<<20))
				case "wrong-space":
					space = "spc_other"
				case "credential":
					space = "business.token.signature"
				}
				_, _ = fmt.Fprintf(w, `{"data":{"id":"inv_delegated","space_id":%q,"group_id":"grp_allowed"}}`, space)
			}))
			defer business.Close()
			principal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer audit.token.signature" ||
					r.URL.Path != "/v1/spaces/spc_demo/audit-logs" || q.Get("limit") != "2" {
					t.Error("audit query lost its scope or used the wrong credential")
				}
				w.Header().Set("X-Request-Id", r.Header.Get("X-Request-Id"))
				w.Header().Set("Content-Type", "application/json")
				if q.Get("action") == "invoice.read" {
					if q.Get("request_id") != allowedRequest.Load() || q.Has("decision_id") {
						t.Error("read receipt query used a different request")
					}
					if receipts.Add(1) == 1 && tc.name == "late-receipt" {
						_, _ = w.Write([]byte(`{"data":[]}`))
						return
					}
					receipt := map[string]string{
						"action": "invoice.read", "outcome": "success", "request_id": q.Get("request_id"),
						"space_id": "spc_demo", "resource_id": "inv_delegated", "resource_type": "invoice",
						"resource_group_id": "grp_allowed", "member_id": "mem_reader", "application_id": "app_invoice",
					}
					switch tc.name {
					case "wrong-member":
						receipt["member_id"] = "mem_other"
					case "wrong-application":
						receipt["application_id"] = "app_other"
					case "wrong-receipt-id":
						receipt["request_id"] = "req_unrelated"
					case "wrong-outcome":
						receipt["outcome"] = "deny"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{receipt}})
					return
				}
				if q.Get("request_id") != deniedRequest.Load() || q.Get("decision_id") != "dec_denied" || q.Get("action") != "authz.check" {
					t.Error("incorrect denied decision query")
				}
				event := map[string]string{
					"member_id": "mem_reader", "application_id": "app_invoice",
					"decision_id": "dec_denied", "request_id": q.Get("request_id"), "outcome": "deny",
					"deny_code": "SCOPE_OUT_OF_BOUNDS", "space_id": "spc_demo", "resource_id": "inv_other",
					"resource_type": "invoice", "resource_group_id": "grp_other", "action": "authz.check", "permission_key": "invoice:read",
				}
				page := map[string]any{"data": []map[string]string{event}}
				switch tc.name {
				case "no-audit":
					page["data"] = []any{}
				case "wrong-id":
					event["decision_id"] = "dec_wrong"
				case "different-request":
					event["request_id"] = "req_wrong"
				case "wrong-resource":
					event["resource_id"] = "inv_wrong"
				case "wrong-code":
					event["deny_code"] = "NO_MATCHING_PERMISSION"
				case "same-group":
					event["resource_group_id"] = "grp_allowed"
				case "unexpected-page":
					page["next_cursor"] = "cursor"
				case "audit-redirect":
					http.Redirect(w, r, sink.URL, http.StatusFound)
					return
				}
				_ = json.NewEncoder(w).Encode(page)
			}))
			defer principal.Close()
			runInvoiceCheck(t, business.URL, principal.URL, verifyTokenInput, tc.want)
			if tc.name == "late-receipt" && (reads.Load() != 1 || receipts.Load() != 2) {
				t.Fatal("a delayed audit receipt must retry only the audit lookup")
			}
		})
	}
}
