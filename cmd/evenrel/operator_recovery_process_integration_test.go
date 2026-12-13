package main

import (
	"bytes"
	"io"
	"net/http"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/operator"
	"github.com/pquerna/otp/totp"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

func TestOperatorRecoveryAcrossPublicProcesses(t *testing.T) {
	ctx := t.Context()
	f := startPublicAuthProcess(t, "https://recovery.example.test")
	list := func(base, token string, expected int) publicProcessResponse {
		t.Helper()
		return f.request(base, http.MethodGet, "/ops/v1/operators", token, "", "", nil, expected)
	}
	operators := publicProcessData[[]operator.Operator](t, list(f.peerOpsURL, f.operatorToken, http.StatusOK))
	if len(operators) != 1 || operators[0].UserID == "" {
		t.Fatal("missing first operator")
	}
	target := operators[0].UserID
	second := f.signInOperator()
	list(f.opsURL, second, http.StatusOK)
	run := func(expected int, argv ...string) string {
		t.Helper()
		status, r, err := f.primary.Exec(ctx, argv, tcexec.Multiplexed())
		if err != nil || status != expected {
			t.Fatalf("host recovery command returned status %d, want %d", status, expected)
		}
		body, err := io.ReadAll(io.LimitReader(r, 4096))
		if err != nil {
			t.Fatal("read host command result")
		}
		return strings.TrimSpace(string(body))
	}
	const cli = "/usr/local/bin/evenrel"
	for _, args := range [][]string{
		{cli, "operator", "recover"},
		{cli, "operator", "recover", "--user-id", "usr_no_operator"},
		{cli, "operator", "recover", "--user-id", target, "extra"},
	} {
		if strings.Contains(run(1, args...), "private TOTP enrollment file:") {
			t.Fatal("invalid command returned recovery material")
		}
	}
	list(f.peerOpsURL, f.operatorToken, http.StatusOK)
	output := run(0, cli, "operator", "recover", "--user-id", target)
	prefix := "operator recovered: " + target + "\nprivate TOTP enrollment file: "
	file, ok := strings.CutPrefix(output, prefix)
	if !ok || path.Dir(file) != "/tmp" || !strings.HasPrefix(path.Base(file), "evenrel-operator-") || !strings.HasSuffix(file, ".totp") {
		t.Fatal("recovery did not report the private enrollment file")
	}
	if run(0, "stat", "-c", "%a", file) != "600" {
		t.Fatal("replacement enrollment is not owner-only")
	}
	r, err := f.primary.CopyFileFromContainer(ctx, file)
	if err != nil {
		t.Fatal("open private enrollment in disposable deployment")
	}
	seed, err := io.ReadAll(io.LimitReader(r, 64))
	closeErr := r.Close()
	defer clear(seed)
	if err != nil || closeErr != nil || len(seed) != 32 || string(seed) == f.operatorSecret ||
		strings.Contains(output, string(seed)) || strings.Contains(output, "ply_sk_") {
		t.Fatal("missing, reused or disclosed operator credentials")
	}
	for _, base := range []string{f.opsURL, f.peerOpsURL} {
		for _, token := range []string{f.operatorToken, second} {
			list(base, token, http.StatusUnauthorized)
		}
	}
	// The next step has not been used with the original factor.
	oldCode, err := totp.GenerateCode(f.operatorSecret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal("generate old one-time code")
	}
	f.operatorLogin(f.opsURL, oldCode, http.StatusUnauthorized)
	code := f.nextTOTP(string(seed))
	login := publicProcessData[struct {
		Access string `json:"access_token"`
		UserID string `json:"user_id"`
	}](t, f.operatorLogin(f.peerOpsURL, code, http.StatusOK))
	if login.UserID != target || login.Access == "" {
		t.Fatal("replacement MFA did not authenticate the original operator")
	}
	list(f.opsURL, login.Access, http.StatusOK)
	f.operatorLogin(f.opsURL, code, http.StatusUnauthorized)
	result := f.request(f.opsURL, http.MethodGet, "/ops/v1/audit-logs?action=ops.operator.recover", login.Access, "", "", nil, http.StatusOK)
	events := publicProcessData[[]audit.Event](t, result)
	if len(events) != 2 || events[0].Outcome != "success" || events[0].ResourceID != target ||
		events[0].ActorType != "deployment_host" || events[0].Plane != "ops" || events[1].Outcome != "failure" ||
		!bytes.Contains(events[0].Metadata, []byte(`"revoked_sessions"`)) ||
		bytes.Contains(result.body, seed) || bytes.Contains(result.body, []byte(f.operatorSecret)) || bytes.Contains(result.body, []byte(file)) {
		t.Fatal("unexpected or sensitive recovery audit")
	}
}
