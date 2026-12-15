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

func TestVerifyAppKeysChecksOnlyDeclaredPinnedSubmodules(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := appKeyGit(t.Context(), dir, args...)
		cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=file",
			"GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid",
			"GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid")
		if err := cmd.Run(); err != nil {
			t.Fatalf("prepare local Git fixture with %s: %v", args[0], err)
		}
	}
	write := func(dir, name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal("write isolated test file")
		}
	}
	const source = "private-source.ts"
	repo, sdk := t.TempDir(), t.TempDir()
	git(sdk, "init", "-q", "--initial-branch=main")
	write(sdk, source, "safe")
	git(sdk, "add", source)
	git(sdk, "commit", "-qm", "SDK")
	git(repo, "init", "-q", "--initial-branch=main")
	for _, path := range []string{"sdk/js", "sdk/go"} {
		git(repo, "submodule", "add", "-q", filepath.ToSlash(sdk), path)
	}
	git(repo, "commit", "-qm", "Pin both SDKs")
	if err := os.Mkdir(filepath.Join(repo, "dist"), 0700); err != nil {
		t.Fatal(err)
	}
	write(repo, "dist/app.js", "safe")
	plain, _, _, err := application.GenerateSecret(string(ids.New[ids.APIKeyID]("key")), make([]byte, 32))
	if err != nil {
		t.Fatal("create unregistered key fixture")
	}
	run := func(check string, rotate bool, paths ...string) {
		t.Helper()
		args := []string{"app-keys", "--json", "--repository", repo, "--client-dist", "dist"}
		for _, path := range paths {
			args = append(args, "--submodule", path)
		}
		cmd := verifyCommand()
		cmd.SetArgs(args)
		var out, diagnostics bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&diagnostics)
		err := cmd.ExecuteContext(t.Context())
		for _, raw := range []string{plain, "ply_sk_", source, repo} {
			if strings.Contains(out.String(), raw) || strings.Contains(diagnostics.String(), raw) ||
				(err != nil && strings.Contains(err.Error(), raw)) {
				t.Fatal("submodule verification leaked a credential or path")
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
			t.Fatal("invalid submodule verification report")
		}
		if check == "" {
			// Count .gitmodules and one file per SDK, excluding the gitlinks.
			if err != nil || response.Scope != "app_keys" || response.Tracked != 3 || response.Artifacts != 1 {
				t.Fatal("expected complete verification of both pinned SDKs")
			}
			return
		}
		details := response.Error.Details
		if err == nil || response.Error.Code != "VALIDATION_FAILED" || details["scope"] != "app_keys" ||
			details["check"] != check || strings.Contains(details["next_step"], "Rotate") != rotate || len(response.Checks) != 0 {
			t.Fatalf("expected %s failure with rotation advice=%t", check, rotate)
		}
	}
	run("git_index", false)
	run("git_index", false, "sdk/js")
	run("git_index", false, "sdk", "sdk/go")
	run("git_index", false, "sdk/go", "sdk/js", "sdk/python")
	run("input", false, "../sdk/js", "sdk/go")
	run("input", false, "sdk/js", "sdk/js", "sdk/go")
	run("", false, "sdk/js", "sdk/go")

	js := filepath.Join(repo, "sdk", "js")
	missing := filepath.Join(repo, "uninitialized")
	if err := os.Rename(js, missing); err != nil {
		t.Fatal(err)
	}
	run("git_index", false, "sdk/js", "sdk/go")
	if err := os.Rename(missing, js); err != nil {
		t.Fatal(err)
	}
	write(js, source, plain)
	run("tracked_files", true, "sdk/js", "sdk/go")
	git(js, "add", source)
	write(js, source, "safe")
	run("git_index", true, "sdk/js", "sdk/go")

	write(js, source, "different but safe")
	git(js, "add", source)
	run("git_index", false, "sdk/js", "sdk/go")
	git(js, "commit", "-qm", "Change SDK commit")
	run("git_index", false, "sdk/js", "sdk/go")
	git(repo, "add", "sdk/js")
	run("", false, "sdk/go", "sdk/js")

	git(js, "submodule", "add", "-q", filepath.ToSlash(sdk), "nested")
	git(js, "commit", "-qm", "Add nested SDK")
	git(repo, "add", "sdk/js")
	run("git_index", false, "sdk/js", "sdk/go")
	run("git_index", false, "sdk/js", "sdk/go", "sdk/js/nested")
}
