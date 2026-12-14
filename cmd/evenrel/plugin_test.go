package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/plugin"
)

func runPlugin(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := pluginCommand()
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(t.Context())
	return out.String(), err
}

func TestPluginOfflineArtifactLifecycle(t *testing.T) {
	t.Setenv("EVENREL_DATABASE_URL", "")
	t.Chdir(t.TempDir())
	seed := filepath.Join(t.TempDir(), "publisher.seed")
	run := func(args ...string) pluginReport {
		t.Helper()
		out, err := runPlugin(t, append(args, "--json")...)
		var report pluginReport
		if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.Action != args[0] ||
			strings.Contains(out, seedPrefix) || strings.Contains(out, seed) {
			t.Fatalf("%s returned an invalid report: %v", args[0], err)
		}
		return report
	}
	initial := run("init")
	validated := run("validate", "plugin.json")
	if validated.ID != initial.ID || validated.Version != initial.Version || len(initial.TrustDigest) != 64 ||
		validated.TrustDigest != initial.TrustDigest || validated.PublisherFingerprint != "" {
		t.Fatal("inconsistent offline validation")
	}
	publisher := run("keygen", "--private-key", seed, "--public-key", "publisher.pub")
	info, err := os.Stat(seed)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatal("publisher seed not private")
	}
	signed := run("sign", "--private-key", seed, "--signature", "plugin.sig")
	verified := run("verify", "plugin.json", "--public-key", "publisher.pub", "--signature", "plugin.sig")
	if len(publisher.PublisherFingerprint) != 64 || signed.PublisherFingerprint != publisher.PublisherFingerprint ||
		verified.PublisherFingerprint != signed.PublisherFingerprint || verified.TrustDigest != validated.TrustDigest {
		t.Fatal("verification lost publisher or trust binding")
	}
	for _, args := range [][]string{
		{"keygen", "--private-key", seed, "--public-key", "another.pub"},
		{"keygen", "--private-key", "another.seed", "--public-key", "publisher.pub"},
		{"init"},
		{"sign", "--private-key", seed, "--signature", "plugin.sig"},
		{"verify", "--public-key", seed, "--signature", "plugin.sig"},
		{"sign", "--private-key", "publisher.pub", "--signature", "another.sig"},
		{"verify", "--signature", "plugin.sig"},
		{"validate", "."},
	} {
		if out, err := runPlugin(t, args...); err == nil || strings.Contains(out, seedPrefix) || strings.Contains(err.Error(), seedPrefix) {
			t.Fatalf("unsafe result from %s", args[0])
		}
	}
	for _, name := range []string{"another.seed", "another.pub", "another.sig"} {
		if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed command left an output")
		}
	}
	run("verify", "--public-key", "publisher.pub", "--signature", "plugin.sig")
	if err := os.WriteFile("plugin.json", append(plugin.Example(), ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runPlugin(t, "verify", "--public-key", "publisher.pub", "--signature", "plugin.sig"); err == nil || out != "" {
		t.Fatal("tampered manifest verified")
	}
}

func TestPluginCLIRejectsInvalidFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, raw := range [][]byte{
		[]byte(`{"client_secret":"private-input"}`), bytes.Repeat([]byte(" "), plugin.MaxManifestSize+1),
	} {
		if err := os.WriteFile("plugin.json", raw, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := runPlugin(t, "validate", "--json")
		if err == nil || out != "" || strings.Contains(err.Error(), "private-input") {
			t.Fatal("invalid manifest was accepted or disclosed")
		}
	}
	if err := os.WriteFile("plugin.json", plugin.Example(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("plugin.json", "link.json"); err == nil {
		if _, err := runPlugin(t, "validate", "link.json"); err == nil {
			t.Fatal("followed a symlink")
		}
	}
	if out, err := runPlugin(t, "validate"); err != nil || !strings.Contains(out, "trust digest:") {
		t.Fatal("missing digest in human output")
	}
}
