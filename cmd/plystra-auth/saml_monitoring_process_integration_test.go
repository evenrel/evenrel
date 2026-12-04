//go:build interop && monitoring

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/plystra/auth/internal/audit"
	"github.com/plystra/auth/internal/enterprise"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestKeycloakSAMLMonitoringResolvesAfterPublicMetadataUpdate(t *testing.T) {
	const jsonType = "application/json"
	f := startPublicAuthProcess(t, "http://localhost")
	idp := startMonitoringKeycloak(t, f.random())
	original := idp.metadata(t)

	admin := f.registerSpaceAdmin(t, "monitoring-admin@example.test", "Workforce", "workforce-monitoring")
	factor := admin.enrollTOTP()
	space := "/v1/spaces/" + admin.spaceID
	f.request(f.principalURL, http.MethodPost, space+"/grants", admin.token, jsonType, "", map[string]any{
		"grantee":     map[string]string{"member_id": admin.memberID},
		"permissions": []string{"auth.connections:manage", "auth.audit:read"}, "scope": "space",
	}, http.StatusOK)

	const name = "Keycloak workforce"
	const redirect = "https://auth.example.test/saml/acs"
	f.step(f.principalURL, admin.token, factor, "sso_connections.create", map[string]any{
		"operation": "sso_connections.create", "space_id": admin.spaceID, "name": name, "provider": "saml",
		"issuer": "", "client_id": "", "redirect_uri": redirect, "groups_claim": "", "role_mappings": nil,
		"client_secret_digest": fmt.Sprintf("%x", sha256.Sum256(nil)),
		"saml_metadata_digest": fmt.Sprintf("%x", sha256.Sum256([]byte(original))), "covers_subtree": false,
	})
	list := space + "/sso-connections"
	created := f.request(f.principalURL, http.MethodPost, list, admin.token, jsonType, "", map[string]string{
		"name": name, "provider": "saml", "saml_metadata": original, "redirect_uri": redirect,
		"issuer": "", "client_id": "", "client_secret": "",
	}, http.StatusOK)
	connection := publicProcessData[enterprise.Connection](t, created)
	if connection.ID == "" || created.etag == "" {
		t.Fatal("Auth did not return the SAML connection and its version")
	}
	scan, alerts := startSAMLMonitor(t, f)
	check := func(wantExit int) enterprise.SAMLTrustReport {
		t.Helper()
		var report enterprise.SAMLTrustReport
		if json.Unmarshal(scan(wantExit, "/tmp/plystra-auth", "sso", "check-saml-certificates"), &report) != nil ||
			report.CheckedConnections != 1 {
			t.Fatal("the monitoring CLI did not report the registered connection")
		}
		return report
	}
	publish := func(wantExit int, window string) {
		t.Helper()
		scan(wantExit, "/bin/sh", "-c", `PATH=/tmp:$PATH /bin/sh /tmp/publish-textfile.sh /tmp "$1"`, "publish-textfile", window)
	}
	report := check(2)
	if len(report.Issues) != 1 || report.Issues[0].Status != "coverage_ending" ||
		report.Issues[0].SpaceID != admin.spaceID || report.Issues[0].ConnectionID != connection.ID ||
		report.Issues[0].CoverageUntil == nil || !report.Issues[0].CoverageUntil.Equal(idp.expiry) {
		t.Fatal("the JSON report did not identify the Keycloak signing certificate's expiry")
	}
	publish(0, "720h")
	fingerprint := alerts("firing", admin.spaceID, connection.ID, original)
	before := scan(0, "cat", "/tmp/plystra-auth-saml-signing-trust.prom")
	publish(1, "0h")
	if !bytes.Equal(before, scan(0, "cat", "/tmp/plystra-auth-saml-signing-trust.prom")) {
		t.Fatal("the failed certificate scan changed the last published metrics")
	}

	idp.addSigner(t, "rsa-generated", "replacement", "3000", map[string][]string{"keySize": {"2048"}})
	replacement := idp.metadata(t)
	if original == replacement {
		t.Fatal("Keycloak did not publish fresh signing metadata")
	}
	path := list + "/" + connection.ID
	change := map[string]string{"saml_metadata": replacement}
	f.request(f.peerURL, http.MethodPatch, path, admin.token, jsonType, created.etag, change, http.StatusForbidden)
	if len(check(2).Issues) != 1 {
		t.Fatal("the denied update removed the monitored issue")
	}
	proof := enterprise.SAMLMetadataUpdateRequest(admin.spaceID, connection.ID, created.etag, replacement)
	f.step(f.principalURL, admin.token, factor, enterprise.SSOConnectionUpdateOperation, proof)
	updated := f.request(f.peerURL, http.MethodPatch, path, admin.token, jsonType, created.etag, change, http.StatusOK)
	if updated.etag == "" || updated.etag == created.etag || publicProcessData[enterprise.Connection](t, updated).ID != connection.ID {
		t.Fatal("the metadata update did not preserve the connection and advance its version")
	}
	if len(check(0).Issues) != 0 {
		t.Fatal("the JSON report still has issues after the authorized update")
	}
	publish(0, "720h")
	if resolved := alerts("resolved", admin.spaceID, connection.ID, replacement); resolved != fingerprint {
		t.Fatal("Alertmanager resolved a different alert")
	}

	auditResponse := f.request(f.principalURL, http.MethodGet, space+"/audit-logs?action=sso.connection.saml_metadata.update",
		admin.token, "", "", nil, http.StatusOK)
	events := publicProcessData[[]audit.Event](t, auditResponse)
	if len(events) != 1 || events[0].Action != "sso.connection.saml_metadata.update" ||
		events[0].MemberID != admin.memberID || events[0].ResourceID != connection.ID || events[0].Outcome != "success" {
		t.Fatal("the Space audit did not attribute a single successful trust change")
	}
	var digests struct {
		Previous string `json:"previous_trust_sha256"`
		Current  string `json:"new_trust_sha256"`
	}
	if json.Unmarshal(events[0].Metadata, &digests) != nil || len(digests.Previous) != 64 ||
		len(digests.Current) != 64 || digests.Previous == digests.Current ||
		bytes.Contains(auditResponse.body, []byte("X509Certificate")) {
		t.Fatal("the Space audit did not expose distinct trust digests safely")
	}
}

func startSAMLMonitor(t *testing.T, f *publicAuthProcess) (
	func(int, ...string) []byte,
	func(string, ...string) string,
) {
	t.Helper()
	type webhookAlert struct {
		Status      string            `json:"status"`
		Fingerprint string            `json:"fingerprint"`
		Labels      map[string]string `json:"labels"`
	}
	type delivery struct {
		raw    []byte
		alerts []webhookAlert
	}
	inbox := make(chan delivery, 16)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		var message struct{ Alerts []webhookAlert }
		if err != nil || r.Method != http.MethodPost || json.Unmarshal(body, &message) != nil {
			http.Error(w, "invalid alert", http.StatusBadRequest)
			return
		}
		select {
		case inbox <- delivery{raw: body, alerts: message.Alerts}:
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "receiver busy", http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(receiver.Close)
	port := receiver.Listener.Addr().(*net.TCPAddr).Port
	nw, err := tcnetwork.New(t.Context())
	if err != nil {
		t.Fatal("create disposable monitoring network", err)
	}
	t.Cleanup(func() { _ = nw.Remove(context.Background()) })
	containerConfig := func(path, content string) testcontainers.ContainerCustomizer {
		return testcontainers.WithFiles(testcontainers.ContainerFile{Reader: strings.NewReader(content), ContainerFilePath: path, FileMode: 0444})
	}
	const deployment = "../../docker/saml-monitoring/"
	exporter := runSAMLMonitoringContainer(t, "prom/node-exporter:v1.12.1",
		tcnetwork.WithNetwork([]string{"exporter"}, nw),
		testcontainers.WithEnv(map[string]string{"PLYSTRA_AUTH_DATABASE_URL": samlMonitorDatabaseURL(t, f)}),
		testcontainers.WithFiles(
			testcontainers.ContainerFile{HostFilePath: f.binary, ContainerFilePath: "/tmp/plystra-auth", FileMode: 0555},
			testcontainers.ContainerFile{HostFilePath: filepath.FromSlash(deployment + "publish-textfile.sh"), ContainerFilePath: "/tmp/publish-textfile.sh", FileMode: 0444}),
		testcontainers.WithCmd("--collector.disable-defaults", "--collector.textfile", "--collector.textfile.directory=/tmp"),
		testcontainers.WithWaitStrategy(wait.ForLog("Listening on")))
	runSAMLMonitoringContainer(t, "prom/alertmanager:v0.35.0",
		tcnetwork.WithNetwork([]string{"alerts"}, nw), testcontainers.WithHostPortAccess(port),
		containerConfig("/etc/alertmanager/alertmanager.yml", fmt.Sprintf(`
route:
  receiver: local
  group_by: [alertname, instance, status]
  group_wait: 0s
  group_interval: 1s
  repeat_interval: 1m
receivers:
  - name: local
    webhook_configs:
      - url: http://%s:%d/
        send_resolved: true
`, testcontainers.HostInternal, port)),
		testcontainers.WithCmd("--config.file=/etc/alertmanager/alertmanager.yml", "--storage.path=/alertmanager", "--cluster.listen-address="),
		testcontainers.WithWaitStrategy(wait.ForLog("Listening on")))
	runSAMLMonitoringContainer(t, "prom/prometheus:v3.16.0",
		tcnetwork.WithNetwork([]string{"prometheus"}, nw),
		containerConfig("/etc/prometheus/prometheus.yml", `
global:
  scrape_interval: 1s
  scrape_timeout: 1s
  evaluation_interval: 1s
rule_files: [/etc/prometheus/rules.yml]
alerting:
  alertmanagers:
    - static_configs:
        - targets: ['alerts:9093']
scrape_configs:
  - job_name: plystra-auth-saml-trust
    static_configs:
      - targets: ['exporter:9100']
`),
		testcontainers.WithFiles(testcontainers.ContainerFile{HostFilePath: filepath.FromSlash(deployment + "rules.yml"), ContainerFilePath: "/etc/prometheus/rules.yml", FileMode: 0444}),
		testcontainers.WithCmd("--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus"),
		testcontainers.WithWaitStrategy(wait.ForLog("Server is ready")))

	scan := func(wantExit int, command ...string) []byte {
		t.Helper()
		status, output, err := exporter.Exec(t.Context(), command, tcexec.Multiplexed())
		if err != nil || status != wantExit {
			t.Fatalf("monitor command %s exit = %d, want %d", command[0], status, wantExit)
		}
		body, err := io.ReadAll(io.LimitReader(output, 64<<10))
		if err != nil {
			t.Fatal("read monitoring command output")
		}
		return body
	}
	awaitAlert := func(status string, privateValues ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				t.Fatalf("the receiver did not get a %s SAML coverage notification", status)
			case message := <-inbox:
				for _, alert := range message.alerts {
					if alert.Labels["alertname"] != "PlystraAuthSAMLCertificateCoverageEnding" || alert.Status != status {
						continue
					}
					if alert.Fingerprint == "" || alert.Labels["severity"] != "warning" || alert.Labels["status"] != "coverage_ending" {
						t.Fatal("the webhook omitted the coverage alert identity")
					}
					for _, value := range append(privateValues, "X509Certificate") {
						if bytes.Contains(message.raw, []byte(value)) {
							t.Fatal("the webhook revealed detailed connection configuration")
						}
					}
					return alert.Fingerprint
				}
			}
		}
	}
	return scan, awaitAlert
}

func samlMonitorDatabaseURL(t *testing.T, f *publicAuthProcess) string {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, f.database.URL)
	if err != nil {
		t.Fatal("connect to disposable monitoring database")
	}
	defer func() { _ = conn.Close(ctx) }()
	password := f.random() // The generated base64url alphabet is safe in a SQL literal.
	if _, err := conn.Exec(ctx, "CREATE ROLE saml_monitor LOGIN PASSWORD '"+password+`';
		GRANT USAGE ON SCHEMA public TO saml_monitor;
		GRANT SELECT (id, space_id, provider, status, saml_idp_certificate)
		ON sso_connections TO saml_monitor`); err != nil {
		t.Fatal("provision read-only monitoring role")
	}
	appURL, _ := publicProcessDatabaseURLs(t, f.database)
	u, err := url.Parse(appURL)
	if err != nil {
		t.Fatal("parse disposable monitoring database URL")
	}
	u.User = url.UserPassword("saml_monitor", password)
	return u.String()
}

func runSAMLMonitoringContainer(t *testing.T, image string, options ...testcontainers.ContainerCustomizer) testcontainers.Container {
	t.Helper()
	service, err := testcontainers.Run(t.Context(), image, options...)
	testcontainers.CleanupContainer(t, service)
	if err != nil {
		t.Fatalf("start disposable %s: %v", image, err)
	}
	return service
}
