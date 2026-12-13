package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

func TestReplicaDrainThroughPublicProcess(t *testing.T) {
	t.Parallel()
	// When supplied, the previous release issues the original tokens and
	// also verifies the refreshed session if traffic rolls back.
	f := startPublicAuthProcessWithPrimary(t, "https://drain.example.test", os.Getenv("EVENREL_TEST_ROLLING_PREVIOUS_BINARY"))
	ctx := t.Context()
	member := f.registerSpaceAdmin(t, "owner@example.test", "Rolling update", "rolling")
	old := f.startConfiguredProcess(f.binary, f.database, func(r *testcontainers.ContainerRequest) {
		r.Env["EVENREL_DRAIN_DELAY"] = "3s"
	})
	endpoint := func(port string) string {
		t.Helper()
		base, err := old.PortEndpoint(ctx, port+"/tcp", "http")
		if err != nil {
			t.Fatal(err)
		}
		return base
	}
	principal, server, ops, health := endpoint("8080"), endpoint("8081"), endpoint("8082"), endpoint("8090")
	get := func(base, path, token string, status int) {
		t.Helper()
		f.request(base, http.MethodGet, path, token, "", "", nil, status)
	}
	get(health, "/readyz", "", http.StatusOK)
	get(principal, "/v1/me", member.token, http.StatusOK)
	get(server, "/server/v1/key", "", http.StatusUnauthorized)
	get(ops, "/ops/v1/settings", f.operatorToken, http.StatusOK)

	// Wait for 100 Continue to prove the retiring process has begun reading
	// this exact refresh. Complete the write only after its listeners close.
	host := strings.TrimPrefix(principal, "http://")
	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"refresh_token": member.refresh, "member_id": member.memberID})
	if err != nil {
		t.Fatal(err)
	}
	_, err = fmt.Fprintf(conn, "POST /v1/auth/refresh HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n", host, len(body))
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	first, err := http.ReadResponse(reader, nil)
	if err != nil || first.StatusCode != http.StatusContinue {
		t.Fatal("retiring process did not accept the refresh", err)
	}
	_ = first.Body.Close()

	// Signal only the fixture's PID 1. Keep the container network published
	// until the process itself closes the listeners.
	exit, _, err := old.Exec(ctx, []string{"kill", "-TERM", "1"})
	if err != nil || exit != 0 {
		t.Fatal("signal retiring process", err)
	}
	status := func() int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, health+"/readyz", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		res, err := f.client.Do(req)
		if err != nil {
			return 0
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	waitFor := func(from, to int) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for {
			got := status()
			if got == to {
				return
			}
			if got != from || time.Now().After(deadline) {
				t.Fatalf("expected readiness transition %d -> %d, got %d", from, to, got)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitFor(http.StatusOK, http.StatusServiceUnavailable)
	get(health, "/healthz", "", http.StatusOK)
	get(principal, "/v1/me", member.token, http.StatusOK)
	get(server, "/server/v1/key", "", http.StatusUnauthorized)
	get(ops, "/ops/v1/settings", f.operatorToken, http.StatusOK)
	get(f.peerURL, "/v1/me", member.token, http.StatusOK)
	waitFor(http.StatusServiceUnavailable, 0)
	get(f.peerOpsURL, "/ops/v1/settings", f.operatorToken, http.StatusOK)
	if _, err := conn.Write(body); err != nil {
		t.Fatal("finish in-flight refresh", err)
	}
	res, err := http.ReadResponse(reader, nil)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatal("in-flight refresh failed during shutdown", err)
	}
	payload, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	tokens := publicProcessData[struct {
		Access string `json:"access_token"`
	}](t, publicProcessResponse{body: payload})
	deadline := time.Now().Add(15 * time.Second)
	for {
		state, err := old.State(ctx)
		if err != nil || state.ExitCode != 0 || time.Now().After(deadline) {
			t.Fatal("retiring process did not exit cleanly", err)
		}
		if !state.Running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	get(f.peerURL, "/v1/me", tokens.Access, http.StatusOK)
	get(f.principalURL, "/v1/me", tokens.Access, http.StatusOK)
}
