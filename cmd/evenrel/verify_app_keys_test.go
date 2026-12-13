package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/ids"
)

func TestVerifyAppKeysInspectsIndexTrackedFilesAndClientBuild(t *testing.T) {
	repo := t.TempDir()
	plain, prefix, _, err := application.GenerateSecret(string(ids.New[ids.APIKeyID]("key")), make([]byte, 32))
	if err != nil {
		t.Fatal("create an unregistered application key fixture")
	}
	git := func(args ...string) {
		t.Helper()
		cmd := appKeyGit(t.Context(), repo, append([]string{"-c", "core.hooksPath=" + t.TempDir()}, args...)...)
		if err := cmd.Run(); err != nil {
			t.Fatalf("prepare isolated verification repository: %v", err)
		}
	}
	write := func(name, body string) {
		t.Helper()
		if os.WriteFile(filepath.Join(repo, name), []byte(body), 0600) != nil {
			t.Fatal("prepare local verification file")
		}
	}
	const client = "browser build"
	const asset = "browser build/private-name.js.map"
	const source = "private-name.ts"
	run := func(dir, want string, detected bool) {
		t.Helper()
		cmd := verifyCommand()
		cmd.SetArgs([]string{"app-keys", "--json", "--repository", repo, "--client-dist", dir})
		var out, diagnostics bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&diagnostics)
		err := cmd.ExecuteContext(t.Context())
		for _, raw := range []string{"ply_sk_", plain, "private-name", filepath.Base(repo)} {
			if strings.Contains(out.String(), raw) || strings.Contains(diagnostics.String(), raw) {
				t.Fatal("verification exposed a key, filename or local directory")
			}
		}
		var response struct {
			appKeyReport
			Error struct {
				Code    string
				Details map[string]string
			}
		}
		if json.Unmarshal(out.Bytes(), &response) != nil {
			t.Fatal("invalid verification report")
		}
		if want != "" {
			details := response.Error.Details
			if err == nil || response.Error.Code != "VALIDATION_FAILED" || details["check"] != want || details["scope"] != "app_keys" ||
				details["next_step"] == "" || details["docs"] == "" || strings.Contains(details["next_step"], "Rotate") != detected || len(response.Checks) != 0 {
				t.Fatalf("expected failed %s check", want)
			}
			return
		}
		if err != nil || response.Scope != "app_keys" || response.Tracked != 1 || response.Artifacts != 1 ||
			response.Checks["git_index"] != "passed" || response.Checks["tracked_files"] != "passed" || response.Checks["client_dist"] != "passed" {
			t.Fatal("expected a complete application key verification report")
		}
	}
	run(client, "repository", false)
	git("init", "-q")
	run(".", "input", false)
	run("../external", "input", false)
	run(".git/objects", "input", false)
	run(client, "client_dist", false)
	if os.Mkdir(filepath.Join(repo, client), 0700) != nil {
		t.Fatal("create client build directory")
	}
	run(client, "git_index", false)
	write(source, prefix)
	git("add", "--", source)
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "unused"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "empty"))
	run(client, "client_dist", false)
	write(asset, "safe public prefix "+prefix)
	run(client, "", false)
	write(client+"/.git", "nested git metadata")
	run(client, "client_dist", false)
	if os.Remove(filepath.Join(repo, client, ".git")) != nil {
		t.Fatal("remove nested fixture")
	}
	write(asset, strings.Repeat("x", (64<<10)-3)+plain)
	run(client, "client_dist", true)
	write(asset, "safe")
	write(source, "\x00embedded "+plain)
	run(client, "tracked_files", true)
	git("add", "--", source)
	write(source, "safe")
	run(client, "git_index", true)
	git("add", "--", source)
	run(client, "", false)
	if os.Remove(filepath.Join(repo, source)) != nil {
		t.Fatal("remove fixture from isolated working tree")
	}
	run(client, "tracked_files", false)
}
