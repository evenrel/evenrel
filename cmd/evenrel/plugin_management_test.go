package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/evenrel/evenrel/internal/pluginhost"
	"github.com/evenrel/evenrel/plugin"
)

const (
	opsFixture    = `{"access_token":"fixture-session","mfa_code":"123456"}`
	opsWithSecret = `{"access_token":"fixture-session","mfa_code":"123456","client_secret":"fixture-client"}`
)

func invokePluginOps(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := pluginCommand()
	cmd.SetIn(strings.NewReader(input))
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(t.Context())
	for _, sensitive := range []string{"fixture-session", "fixture-client", "123456", "fixture-response"} {
		if strings.Contains(out.String(), sensitive) || err != nil && strings.Contains(err.Error(), sensitive) {
			t.Fatal("the management CLI exposed credentials or the raw API response")
		}
	}
	return out.String(), err
}

func TestPluginManagementStepUpBindsExactChange(t *testing.T) {
	t.Chdir(t.TempDir())
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := plugin.Example()
	signature, err := plugin.Sign(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	m, err := plugin.Verify(raw, pub, signature)
	if err != nil {
		t.Fatal(err)
	}
	digest := m.TrustDigest()
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(pub))
	for path, data := range map[string][]byte{
		"plugin.json": raw, "plugin.sig": pluginEncoding("", signature), "publisher.pub": pluginEncoding("", pub),
	} {
		if err := writePluginFile(path, data); err != nil {
			t.Fatal(err)
		}
	}

	for _, action := range []string{"install", "enable", "disable", "rotate-secret", "upgrade", "rollback", "uninstall", "revoke-key"} {
		t.Run(action, func(t *testing.T) {
			const source = "41982cc6-696d-4665-b918-b46c3a85b1e9"
			input := opsFixture
			want := pluginhost.Change{Action: action}
			args := []string{action}
			if action == "install" || action == "revoke-key" {
				want.PublicKey, want.PublisherFingerprint = pub, fingerprint
				args = append(args, "--public-key", "publisher.pub", "--publisher-fingerprint", fingerprint)
			} else {
				want.ID, want.Revision = source, 7
				args = append(args, "--id", source, "--revision", "7")
			}
			if action == "install" || action == "upgrade" {
				want.Signature, want.Manifest = signature, raw
				args = append(args, "--signature", "plugin.sig")
			}
			if action == "install" || action == "rotate-secret" {
				input = opsWithSecret
				want.ClientSecret = "fixture-client"
			}
			switch action {
			case "install":
				want.TrustDigest, want.ClientID, want.CallbackBase = digest, "client", "https://signin.example.org/providers"
				args = append(args, "--trust-digest", digest, "--client-id", want.ClientID, "--callback-base", want.CallbackBase)
			case "rollback":
				want.Version = "1.0.0"
				args = append(args, "--version", want.Version)
			}

			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-session" || r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("invalid operations authentication or request envelope")
				}
				data, err := io.ReadAll(r.Body)
				if err != nil || bytes.Contains(data, []byte("fixture-session")) {
					t.Error("invalid operations request body")
				}
				w.Header().Set("Content-Type", "application/json")
				switch calls.Add(1) {
				case 1:
					var proof struct {
						Code      string            `json:"mfa_code"`
						Operation string            `json:"operation"`
						Request   pluginhost.Change `json:"request"`
					}
					if r.URL.Path != "/ops/v1/auth/step-up" || json.Unmarshal(data, &proof) != nil ||
						proof.Code != "123456" || proof.Operation != "ops.plugins.change" || !reflect.DeepEqual(proof.Request, want) {
						t.Error("step-up did not bind the intended operation and payload")
					}
					_, _ = io.WriteString(w, `{"data":{"accepted":true}}`)
				case 2:
					var got pluginhost.Change
					if r.URL.Path != "/ops/v1/plugins" || json.Unmarshal(data, &got) != nil || !reflect.DeepEqual(got, want) ||
						bytes.Contains(data, []byte("mfa_code")) {
						t.Error("request changed after step-up or repeated the MFA code")
					}
					_, _ = io.WriteString(w, `{"data":{"id":"source","revision":8,"client_secret":"fixture-response"}}`)
				default:
					t.Error("unexpected retry")
				}
			}))
			defer server.Close()
			out, err := invokePluginOps(t, input, append(args, "--ops-url", server.URL)...)
			var result pluginhost.Installation
			if err != nil || calls.Load() != 2 || json.Unmarshal([]byte(out), &result) != nil || result.ID != "source" || result.Revision != 8 {
				t.Fatalf("management command failed: %v", err)
			}
			if action == "install" {
				for i, arg := range args {
					if arg == "--publisher-fingerprint" || arg == "--trust-digest" {
						tampered := append([]string(nil), args...)
						tampered[i+1] = strings.Repeat("0", 64)
						if _, err := invokePluginOps(t, input, append(tampered, "--ops-url", server.URL)...); err == nil || calls.Load() != 2 {
							t.Fatal("mismatched trust reached the operations API")
						}
					}
				}
			}
		})
	}
}

func TestPluginManagementListAndDenials(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != "/ops/v1/plugins" || r.Header.Get("Authorization") != "Bearer fixture-session" {
			t.Error("list must use a single authenticated GET")
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"source","revision":8,"client_secret":"fixture-response","removal_impact":{"linked_users":4,"users_without_alternative":2,"active_sessions":1}}]}`)
	}))
	defer server.Close()
	out, err := invokePluginOps(t, `{"access_token":"fixture-session"}`, "list", "--ops-url", server.URL)
	var list []pluginhost.Installation
	if err != nil || json.Unmarshal([]byte(out), &list) != nil || len(list) != 1 || list[0].ID != "source" {
		t.Fatal("could not list installations")
	}
	if list[0].RemovalImpact == nil || *list[0].RemovalImpact != (pluginhost.RemovalImpact{LinkedUsers: 4, UsersWithoutAlternative: 2, ActiveSessions: 1}) {
		t.Fatal("the CLI dropped the removal impact")
	}
	for _, bad := range []string{"", `{}`, `{"access_token":"fixture-session","unexpected":true}`, `{"access_token":"fixture-session"}`} {
		if _, err := invokePluginOps(t, bad, "enable", "--id", "source", "--revision", "1", "--ops-url", server.URL); err == nil {
			t.Fatal("accepted incomplete credentials")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("unexpected network request")
	}
	for _, status := range []int{http.StatusForbidden, http.StatusTemporaryRedirect, http.StatusOK} {
		var attempts atomic.Int32
		denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) != 1 || r.URL.Path != "/ops/v1/auth/step-up" {
				t.Error("a rejected step-up reached the mutation")
			}
			w.Header().Set("Location", server.URL)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"data":{"accepted":false},"error":"fixture-response"}`)
		}))
		out, err := invokePluginOps(t, opsWithSecret, "rotate-secret", "--id", "source", "--revision", "1", "--ops-url", denied.URL)
		denied.Close()
		if err == nil || attempts.Load() != 1 || calls.Load() != 1 || out != "" {
			t.Fatalf("did not fail closed for status %d", status)
		}
	}
}
