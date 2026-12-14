package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func runInit(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := initCommand()
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(t.Context())
	return out.String(), err
}

func TestInitSkillsRecommendsFromLocalProject(t *testing.T) {
	t.Setenv("EVENREL_DATABASE_URL", "")
	const app, admin, extension = "evenrel-app", "evenrel-admin", "evenrel-plugin"
	const manifest = `{"api_version":"evenrel.plugin.v1","name":"private-project-name"}`
	const ops = `{"paths":{"/ops/v1/settings":{"get":{}}},"info":{"title":"private-project-name"}}`
	const server = `{"paths":{"/server/v1/authz/check":{"post":{}}}}`
	for _, test := range []struct {
		name, task, basis string
		files             map[string]string
		want              []string
	}{
		{"go", "auto", "application_default", map[string]string{"go.mod": "private-project-name"}, []string{app}},
		{"web", "auto", "application_default", map[string]string{"package.json": "{}"}, []string{app}},
		{"api", "auto", "openapi_paths", map[string]string{"openapi.json": server}, []string{app}},
		{"console", "auto", "openapi_paths", map[string]string{"openapi/ops.json": ops, "package.json": "{}"}, []string{admin}},
		{"spaces", "auto", "openapi_paths", map[string]string{"openapi/principal.json": `{"paths":{"/v1/spaces/{id}/roles":{}}}`}, []string{admin}},
		{"mixed", "auto", "openapi_paths", map[string]string{"openapi/ops.json": ops, "openapi/server.json": server}, []string{app, admin}},
		{"plugin", "auto", "plugin_manifest", map[string]string{"plugin.json": manifest, "go.mod": "module example"}, []string{extension}},
		{"plugin with ops", "auto", "plugin_manifest_and_openapi_paths", map[string]string{"plugin.json": manifest, "openapi/ops.json": ops}, []string{extension, admin}},
		{"new plugin", "plugin", "explicit_task", nil, []string{extension}},
		{"new", "both", "explicit_task", nil, []string{app, admin}},
		{"explicit", "admin", "explicit_task", map[string]string{"openapi.json": "private-project-name"}, []string{admin}},
		{"override", "app", "explicit_task", map[string]string{"openapi.json": ops}, []string{app}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range test.files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			out, err := runInit(t, "skills", "--project", dir, "--task", test.task, "--json")
			var report skillReport
			if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.Scope != "skill_recommendations" ||
				report.Basis != test.basis || !slices.Equal(report.Recommended, test.want) || strings.Contains(out, "private-project-name") {
				t.Fatalf("incorrect recommendation for %s: %v", test.name, err)
			}
			if test.task == "auto" && len(report.Markers) != len(test.files) || test.task != "auto" && len(report.Markers) != 0 {
				t.Fatal("unexpected project markers")
			}
		})
	}
}

func TestInitSkillsRejectsInvalidInputsWithoutInitialization(t *testing.T) {
	t.Setenv("EVENREL_DATABASE_URL", "")
	dir := t.TempDir()
	invalid := func(args ...string) {
		t.Helper()
		out, err := runInit(t, append([]string{"skills", "--json", "--project", dir}, args...)...)
		var result struct {
			Error struct {
				Code    string            `json:"code"`
				Details map[string]string `json:"details"`
			} `json:"error"`
		}
		if err == nil || json.Unmarshal([]byte(out), &result) != nil || result.Error.Code != "VALIDATION_FAILED" ||
			result.Error.Details["docs"] != "https://github.com/evenrel/evenrel#integrate-an-app-or-build-a-management-console" ||
			result.Error.Details["next_step"] == "" ||
			strings.Contains(out+err.Error(), "private-input") || strings.Contains(out, "bootstrap API key") {
			t.Fatal("expected a redacted project error and recovery instructions")
		}
	}
	invalid()
	invalid("--task", "private-input")
	invalid("--project", filepath.Join(dir, "private-input"))
	invalid("private-input")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("skill recommendation wrote to the project")
	}
	path := filepath.Join(dir, "openapi.json")
	for _, doc := range []string{`{"info":"private-input"}`, "private-input", `{"paths":{},"info":"` + strings.Repeat("a", 2<<20) + `"}`} {
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		invalid()
	}
	if out, err := runInit(t, "skils"); err == nil || !strings.Contains(err.Error(), "unknown command") || strings.Contains(out, "bootstrap API key (shown once)") {
		t.Fatal("a mistyped subcommand must never enter deployment initialization")
	}
}
