package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/evenrel/evenrel/internal/secret"
)

func verifyHTTPAndSDKDenials(t *testing.T, f *publicAuthProcess, s oauthInvoiceApprovalSetup, issuer, serverURL, principal string) {
	t.Helper()
	const requestID = "req_direct_denial_verification"
	check := server.CheckBody{
		Subject: server.CheckSubject{Token: s.childToken}, Action: "invoice:read",
		Resource: server.CheckResource{Type: "invoice", ID: "inv_other", SpaceID: s.customer.spaceID, GroupID: s.rootGroupID},
	}
	direct := publicProcessData[server.CheckDecision](t, f.request(serverURL, http.MethodPost,
		"/server/v1/authz/check", s.serverKey, "application/json", "", check, http.StatusOK, http.Header{"X-Request-Id": {requestID}}))
	dir := t.TempDir()
	consumer, binary := filepath.Join(dir, "consumer.exe"), filepath.Join(dir, "evenrel.exe")
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", consumer, "./testdata/denial")
	build.Dir = filepath.Join("..", "..", "sdk", "go")
	if err := build.Run(); err != nil {
		t.Fatalf("build independent SDK consumer: %v", err)
	}
	if err := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, ".").Run(); err != nil {
		t.Fatalf("build verification CLI: %v", err)
	}
	run := func(cmd *exec.Cmd, value any) ([]byte, error) {
		t.Helper()
		input, err := json.Marshal(value)
		if err != nil {
			t.Fatal("encode verification input")
		}
		cmd.Stdin = bytes.NewReader(input)
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		out, err := cmd.Output()
		for _, raw := range s.secrets {
			if raw != "" && (bytes.Contains(out, []byte(raw)) || bytes.Contains(diagnostics.Bytes(), []byte(raw))) {
				t.Fatal("verification process disclosed a credential")
			}
		}
		return out, err
	}
	out, err := run(exec.CommandContext(t.Context(), consumer), map[string]any{
		"Issuer": issuer, "ClientID": s.clientID, "Endpoint": serverURL, "APIKey": s.serverKey, "Check": check,
	})
	var sdk server.CheckDecision
	if err != nil || json.Unmarshal(out, &sdk) != nil || sdk.DecisionID == direct.DecisionID ||
		sdk.DenyCode != "SCOPE_OUT_OF_BOUNDS" || direct.DenyCode != sdk.DenyCode {
		t.Fatal("expected separate HTTP and SDK denials for the out-of-scope invoice")
	}
	verify := func(input denialEvidence, wantFailure string) {
		t.Helper()
		out, err := run(exec.CommandContext(t.Context(), binary, "verify", "authz-denial", "--json",
			"--principal-origin", principal, "--space-id", s.customer.spaceID), input)
		var result struct {
			Scope, Decision, Transport string
			Checks                     map[string]string
			Error                      struct {
				Code    string
				Details map[string]string
			}
		}
		if json.Unmarshal(out, &result) != nil {
			t.Fatal("verification CLI did not return JSON")
		}
		if wantFailure != "" {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || result.Error.Code != "VALIDATION_FAILED" ||
				result.Error.Details["check"] != wantFailure || result.Error.Details["next_step"] == "" || len(result.Checks) != 0 {
				t.Fatalf("expected CLI rejection at %s", wantFailure)
			}
			return
		}
		if err != nil || result.Scope != "authz_denial" || result.Decision != "deny" || result.Transport != "not_recorded" ||
			result.Checks["denial_audit"] != "passed" || result.Checks["decision_match"] != "passed" || result.Checks["owner_chain"] != "passed" {
			t.Fatalf("verification failed: code=%s check=%s", result.Error.Code, result.Error.Details["check"])
		}
	}
	input := denialEvidence{Audit: secret.New(s.customer.token), ApplicationID: s.appID, MemberID: s.childID,
		Action: check.Action, Resource: check.Resource, Decision: direct, RequestID: requestID}
	verify(input, "")
	input.Decision = sdk
	verify(input, "decision_match")
	input.RequestID = ""
	verify(input, "")
	mismatch := input
	mismatch.Resource.GroupID = s.projectID
	verify(mismatch, "decision_match")
	mismatch = input
	mismatch.MemberID = s.parentID
	verify(mismatch, "decision_match")
	mismatch = input
	mismatch.Action = "invoice:approve"
	verify(mismatch, "decision_match")
	input.Audit = secret.New(s.publisher.token)
	verify(input, "denial_audit")
}
