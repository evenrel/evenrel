//go:build performance

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/evenrel/evenrel/internal/testdb"
)

const performanceAction = "benchmark:read"

func TestAuthzHTTPPerformanceThroughPublicProcess(t *testing.T) {
	const samples = 60
	const warmup = 5
	const batchSize = 100
	const requestSpacing = 20 * time.Millisecond
	const opsSpacing = 250 * time.Millisecond

	f := startPublicAuthProcess(t, "http://localhost")
	spaceID, agentID, agentKey, key, _ := createAuthzPerformanceFixture(t, f, time.Hour)
	image := strings.TrimSpace(os.Getenv("EVENREL_TEST_POSTGRES_IMAGE"))
	if image == "" {
		image = testdb.DefaultPostgresImage
	}
	t.Logf("Go %s, host %s/%s, %d logical CPUs, database image %s; %d measured requests per case, %d warmup requests, %s minimum server request spacing",
		runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), image, samples, warmup, requestSpacing)
	t.Logf("single client stream; %d items per batch; loaded cases target one authenticated ops settings request every %s", batchSize, opsSpacing)
	t.Log("native Agent key subject; business checks bypass the subject decision cache; HTTP timings include normal application key and authorization checks")

	for _, scenario := range []struct {
		name  string
		path  string
		items int
		load  bool
	}{
		{name: "quiet-single", path: "/server/v1/authz/check", items: 1},
		{name: "quiet-batch", path: "/server/v1/authz/batch-check", items: batchSize},
		{name: "ops-load-single", path: "/server/v1/authz/check", items: 1, load: true},
		{name: "ops-load-batch", path: "/server/v1/authz/batch-check", items: batchSize, load: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			checks := make([]server.CheckBody, scenario.items)
			for i := range checks {
				checks[i] = server.CheckBody{
					Subject: server.CheckSubject{Token: agentKey},
					Action:  performanceAction,
					Resource: server.CheckResource{
						Type: "document", ID: "benchmark-document-" + strconv.Itoa(i+1),
						SpaceID: spaceID, OwnerMemberID: agentID,
					},
				}
			}
			var input any = checks[0]
			if scenario.items == batchSize {
				input = server.BatchCheckBody{Requests: checks}
			}
			payload, err := json.Marshal(input)
			if err != nil {
				t.Fatal("encode authorization workload")
			}
			call := func() time.Duration {
				t.Helper()
				elapsed, data, err := performanceRequest(t.Context(), f.client, http.MethodPost, f.serverURL+scenario.path, key, payload)
				if err != nil {
					t.Fatal(err)
				}
				decisions := make([]server.CheckDecision, 1)
				if scenario.items == 1 {
					err = json.Unmarshal(data, &decisions[0])
				} else {
					err = json.Unmarshal(data, &decisions)
				}
				if err != nil || len(decisions) != scenario.items {
					t.Fatalf("expected %d authorization decisions", scenario.items)
				}
				ids := make(map[string]struct{}, len(decisions))
				for _, decision := range decisions {
					if decision.Decision != "allow" || decision.DenyCode != "" || decision.DecisionID == "" || decision.PolicyVersion == "" {
						t.Fatalf("unexpected authorization result: decision=%q, deny_code=%q", decision.Decision, decision.DenyCode)
					}
					ids[decision.DecisionID] = struct{}{}
				}
				if len(ids) != scenario.items {
					t.Fatal("authorization response reused a decision ID across batch items")
				}
				return elapsed
			}
			for range warmup {
				call()
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var drain func() performanceOpsResult
			if scenario.load {
				drain = startPerformanceOpsLoad(t, ctx, f, opsSpacing)
				t.Cleanup(func() {
					cancel()
					drain()
				})
			}
			latencies := make([]time.Duration, 0, samples)
			measuredAt := time.Now()
			for range samples {
				started := time.Now()
				latencies = append(latencies, call())
				if remaining := requestSpacing - time.Since(started); remaining > 0 {
					select {
					case <-time.After(remaining):
					case <-ctx.Done():
						t.Fatal("authorization measurement canceled")
					}
				}
			}
			window := time.Since(measuredAt)
			cancel()
			slices.Sort(latencies)
			t.Logf("%s: requests=%d items_per_request=%d wall=%s p50=%s p95=%s max=%s",
				scenario.name, len(latencies), scenario.items, window, latencies[samples/2-1], latencies[(95*samples+99)/100-1], latencies[samples-1])
			if drain != nil {
				result := drain()
				if result.err != nil || result.completed == 0 {
					t.Fatalf("ops load did not overlap measurement: completed=%d, error=%v", result.completed, result.err)
				}
				t.Logf("%s: concurrent ops GETs completed=%d", scenario.name, result.completed)
			}
		})
	}
}

func createAuthzPerformanceFixture(t *testing.T, f *publicAuthProcess, agentLifetime time.Duration) (spaceID, agentID, agentKey, applicationKey string, agentExpiry time.Time) {
	t.Helper()
	const jsonType = "application/json"
	permission := map[string]string{"key": performanceAction}
	f.step(f.opsURL, f.operatorToken, f.operatorSecret, "ops.permissions.create", permission)
	f.request(f.opsURL, http.MethodPost, "/ops/v1/permissions", f.operatorToken, jsonType, "", permission, http.StatusOK)

	admin := f.registerSpaceAdmin(t, "performance-admin@example.test", "Authorization performance", "authorization-performance")
	factor := admin.enrollTOTP()
	space := "/v1/spaces/" + admin.spaceID
	f.request(f.principalURL, http.MethodPost, space+"/grants", admin.token, jsonType, "", map[string]any{
		"grantee": map[string]string{"member_id": admin.memberID}, "scope": "space",
		"permissions": []string{"auth.applications:manage", "auth.agents:create", performanceAction},
	}, http.StatusOK)
	scopes := []string{"auth.authz:check"}
	appBody := map[string]any{
		"name": "Authorization performance", "visibility": "private", "manifest_permissions": scopes,
		"redirect_uris": []string{"https://benchmark.example.test/callback"},
	}
	f.step(f.principalURL, admin.token, factor, "applications.register", map[string]any{
		"space_id": admin.spaceID, "name": appBody["name"], "visibility": appBody["visibility"],
		"redirect_uris": appBody["redirect_uris"], "manifest_permissions": scopes,
	})
	app := publicProcessData[struct {
		ID string `json:"id"`
	}](t, f.request(f.principalURL, http.MethodPost, space+"/applications", admin.token, jsonType, "", appBody, http.StatusOK))
	if app.ID == "" {
		t.Fatal("application registration omitted its ID")
	}
	f.step(f.principalURL, admin.token, factor, "installations.create", map[string]string{
		"space_id": admin.spaceID, "application_id": app.ID, "scope": "space",
	})
	f.request(f.principalURL, http.MethodPost, space+"/installations", admin.token, jsonType, "", map[string]string{"application_id": app.ID}, http.StatusOK)
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	restrictions := []map[string]any{{"space_id": admin.spaceID, "include_descendants": false}}
	const keyName = "benchmark-check"
	f.step(f.principalURL, admin.token, factor, "applications.keys.create", map[string]any{
		"application_id": app.ID, "name": keyName, "grants": scopes, "restrict_to": restrictions,
		"expires_at": expiry, "allow_subject_assertion": false,
	})
	key := publicProcessData[struct {
		Secret string `json:"secret"`
	}](t, f.request(f.principalURL, http.MethodPost, "/v1/applications/"+app.ID+"/api-keys", admin.token, jsonType, "", map[string]any{
		"name": keyName, "grants": scopes, "restrict_to": restrictions, "expires_at": expiry,
	}, http.StatusOK)).Secret
	if key == "" {
		t.Fatal("application key creation omitted its one-time secret")
	}

	code := f.nextTOTP(factor)
	agentExpiry = time.Now().UTC().Add(agentLifetime).Truncate(time.Microsecond)
	agentBody := map[string]any{"name": "Authorization performance reader", "source": "manual", "expires_at": agentExpiry}
	f.request(f.principalURL, http.MethodPost, "/v1/auth/step-up", admin.token, jsonType, "", map[string]any{
		"operation": "me.agents.create", "mfa_code": code, "request": agentBody,
	}, http.StatusOK)
	agent := publicProcessData[struct {
		Agent struct {
			ID        string    `json:"id"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"agent"`
		Key string `json:"agent_key"`
	}](t, f.request(f.principalURL, http.MethodPost, "/v1/me/agents", admin.token, jsonType, "", agentBody, http.StatusOK))
	if agent.Agent.ID == "" || agent.Key == "" || !agent.Agent.ExpiresAt.Equal(agentExpiry) {
		t.Fatal("performance Agent creation omitted its ID or credential, or changed the expiry")
	}
	f.request(f.principalURL, http.MethodPut, "/v1/me/agents/"+agent.Agent.ID+"/grants", admin.token, jsonType, "", map[string]any{
		"permissions": []string{performanceAction}, "scope": "space",
	}, http.StatusOK)
	return admin.spaceID, agent.Agent.ID, agent.Key, key, agent.Agent.ExpiresAt
}

type performanceOpsResult struct {
	completed int
	err       error
}

func startPerformanceOpsLoad(t *testing.T, ctx context.Context, f *publicAuthProcess, interval time.Duration) func() performanceOpsResult {
	t.Helper()
	opsURL := f.opsURL + "/ops/v1/settings"
	if _, _, err := performanceRequest(ctx, f.client, http.MethodGet, opsURL, f.operatorToken, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var result performanceOpsResult
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _, err := performanceRequest(ctx, f.client, http.MethodGet, opsURL, f.operatorToken, nil)
				if err != nil {
					if ctx.Err() == nil {
						result.err = err
					}
					return
				}
				result.completed++
			}
		}
	}()
	return func() performanceOpsResult {
		<-done
		return result
	}
}

func performanceRequest(ctx context.Context, client *http.Client, method, endpoint, token string, payload []byte) (time.Duration, json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, fmt.Errorf("construct %s performance request", method)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if len(payload) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	started := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s request failed", method, req.URL.Path)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	elapsed := time.Since(started)
	if err != nil {
		return 0, nil, fmt.Errorf("read %s %s response", method, req.URL.Path)
	}
	var envelope struct {
		Data  json.RawMessage `json:"data"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	err = json.Unmarshal(body, &envelope)
	if res.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("%s %s returned HTTP %d (%q)", method, req.URL.Path, res.StatusCode, envelope.Error.Code)
	}
	if err != nil || len(envelope.Data) == 0 || bytes.Equal(envelope.Data, []byte("null")) {
		return 0, nil, fmt.Errorf("%s %s response omitted data", method, req.URL.Path)
	}
	return elapsed, envelope.Data, nil
}
