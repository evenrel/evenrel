package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/plugin"
	"github.com/spf13/cobra"
)

type skillReport struct {
	Scope       string   `json:"scope"`
	Markers     []string `json:"markers"`
	Basis       string   `json:"basis"`
	Recommended []string `json:"recommended"`
}

func initSkillsCommand() *cobra.Command {
	var project, task string
	var asJSON bool
	cmd := &cobra.Command{
		Use:           "skills",
		Short:         "recommend EvenRel Skills offline without initializing a deployment or installing files",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			var result *skillReport
			var failure *apierr.Error
			if len(args) > 0 {
				failure = skillInputFailure("Use --project to specify a project directory.")
			} else {
				result, failure = recommendSkills(project, task)
			}
			if failure != nil {
				if asJSON {
					if err := json.NewEncoder(cmd.OutOrStdout()).Encode(failure); err != nil {
						return err
					}
				}
				return failure
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Recommended Skills (%s): %s\n", result.Basis, strings.Join(result.Recommended, ", "))
			return err
		},
	}
	cmd.Flags().StringVar(&project, "project", ".", "trusted local project directory")
	cmd.Flags().StringVar(&task, "task", "auto", "integration task: auto, app, plugin, admin, or both (app and admin)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the recommendations as JSON")
	return cmd
}

func skillInputFailure(advice string) *apierr.Error {
	failure := apierr.New("VALIDATION_FAILED", advice)
	failure.Details = map[string]string{
		"scope": "skill_recommendations", "next_step": advice,
		"docs": "https://github.com/evenrel/evenrel#integrate-an-app-or-build-a-management-console",
	}
	return failure
}

func recommendSkills(project, task string) (*skillReport, *apierr.Error) {
	if task != "auto" && task != "app" && task != "plugin" && task != "admin" && task != "both" {
		return nil, skillInputFailure("Choose --task auto, app, plugin, admin, or both.")
	}
	root, err := os.OpenRoot(project)
	if err != nil {
		return nil, skillInputFailure("Select a readable project directory with --project.")
	}
	defer func() { _ = root.Close() }()
	report := &skillReport{Scope: "skill_recommendations", Markers: []string{}, Basis: "explicit_task"}
	app, admin := task == "app" || task == "both", task == "admin" || task == "both"
	extension := task == "plugin"
	if task == "auto" {
		report.Basis = "openapi_paths"
		for _, name := range []string{"go.mod", "go.work", "package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "plugin.json", "openapi.json", "openapi/ops.json", "openapi/server.json", "openapi/principal.json"} {
			info, err := root.Lstat(name)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() {
				return nil, skillInputFailure("Use regular project manifests and OpenAPI files inside the project directory.")
			}
			if name == "plugin.json" {
				var marker struct {
					APIVersion string `json:"api_version"`
				}
				if readSkillDocument(root, name, plugin.MaxManifestSize, &marker) != nil || marker.APIVersion != plugin.APIVersion {
					continue
				}
				extension = true
			}
			report.Markers = append(report.Markers, name)
			if !strings.HasPrefix(name, "openapi") {
				continue
			}
			paths, err := skillContractPaths(root, name)
			if err != nil {
				return nil, skillInputFailure("Provide a readable OpenAPI JSON document with paths, up to 2 MiB per file, or select an explicit --task.")
			}
			for path := range paths {
				app = app || strings.HasPrefix(path, "/server/v1/") || strings.HasPrefix(path, "/v1/auth/")
				admin = admin || strings.HasPrefix(path, "/ops/v1/") || strings.HasPrefix(path, "/v1/spaces/")
			}
		}
		if len(report.Markers) == 0 {
			return nil, skillInputFailure("Select a project with a supported manifest or specify --task app, plugin, admin, or both.")
		}
		if extension {
			report.Basis = "plugin_manifest"
			if app || admin {
				report.Basis = "plugin_manifest_and_openapi_paths"
			}
		} else if !app && !admin {
			report.Basis = "application_default"
			app = true
		}
	}
	if app {
		report.Recommended = append(report.Recommended, "evenrel-app")
	}
	if extension {
		report.Recommended = append(report.Recommended, "evenrel-plugin")
	}
	if admin {
		report.Recommended = append(report.Recommended, "evenrel-admin")
	}
	return report, nil
}

func skillContractPaths(root *os.Root, name string) (map[string]json.RawMessage, error) {
	var doc struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if readSkillDocument(root, name, 2<<20, &doc) != nil || doc.Paths == nil {
		return nil, errors.New("invalid local OpenAPI document")
	}
	return doc.Paths, nil
}

func readSkillDocument(root *os.Root, name string, limit int64, out any) error {
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return errors.New("invalid local project file")
	}
	return json.Unmarshal(data, out)
}
