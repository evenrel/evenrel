package buildcontract

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestMakeCheckContainsRequiredGates(t *testing.T) {
	root := repositoryRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	makefile := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, required := range []string{
		"check: gen",
		"git diff --exit-code",
		"$(MAKE) web-check",
		"$(MAKE) sdk-contract-check",
		"$(GO) run ./cmd/evenrel verify app-keys --json --repository . --client-dist web/dist/hosted --submodule sdk/go --submodule sdk/js --submodule sdk/python",
		"$(MAKE) go-sdk-check",
		"$(MAKE) js-sdk-check",
		"$(MAKE) python-sdk-check",
		"$(MAKE) -C sdk/python check",
		"$(GO) test -race -tags pysdk ./internal/plane/server",
		"cd sdk/js && bun install --frozen-lockfile --ignore-scripts && bun run build && bun run test",
		"node --test sdk/js/test/client.test.mjs",
		"$(GO) test -race -tags jssdk ./internal/plane/server",
		"$(GO) -C sdk/go mod verify",
		"$(GO) -C sdk/go test -race ./...",
		"$(GO) -C sdk/go vet ./...",
		"$(GO) tool govulncheck -C sdk/go ./...",
		"$(GO) tool golangci-lint run",
		"$(MAKE) -j2 check-race",
		"check-race: check-race-workspace check-race-scim",
		"$(GO) test -race ./...",
		"$(GO) test -race ./cmd/evenrel",
		`-skip "$(SCIM_RACE_TEST)"`,
		`-run "$(SCIM_RACE_TEST)"`,
		"$(GO) tool govulncheck ./...",
	} {
		if !strings.Contains(makefile, required) {
			t.Errorf("Makefile is missing check gate %q", required)
		}
	}
	for _, lang := range []string{"go", "js", "python"} {
		if !strings.Contains(makefile, "git diff --no-index --exit-code --ignore-cr-at-eol openapi/server.json sdk/"+lang+"/openapi/server.json") {
			t.Errorf("missing server contract comparison for %s", lang)
		}
	}
	webCheck := "web-check:\n\tcd web && bun install --frozen-lockfile && bun run typecheck && bun run test --run && bun run build"
	if !strings.Contains(makefile, webCheck) {
		t.Error("web-check must require the hosted workspace, typecheck, run tests and build")
	}
	if !strings.Contains(makefile, "$(GO) run ./internal/tools/openapi\n\tcd web && bun install --frozen-lockfile && bun run gen") {
		t.Error("make gen must refresh the hosted client types after the OpenAPI documents")
	}
}

func TestRepositoryModuleAndLayout(t *testing.T) {
	root := repositoryRoot(t)
	goMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"module github.com/evenrel/evenrel", "go 1.26"} {
		if !strings.Contains(string(goMod), required) {
			t.Errorf("go.mod is missing %q", required)
		}
	}
	for _, directory := range []string{
		"cmd/evenrel",
		"internal/route",
		"internal/plane/principal",
		"internal/plane/server",
		"internal/plane/ops",
		"internal/authz/engine",
		"internal/authz/delta",
		"migrations",
		"schema",
		"openapi",
		"web/hosted",
		"sdk/go",
		"sdk/js",
		"sdk/python",
		"skills/evenrel-app",
		"skills/evenrel-admin",
		"skills/evenrel-plugin",
	} {
		if info, statErr := os.Stat(filepath.Join(root, directory)); statErr != nil || !info.IsDir() {
			t.Errorf("required directory %q is missing", directory)
		}
	}
}

func TestEngineeringToolsArePinnedAndBoundaryRulesAreConfigured(t *testing.T) {
	root := repositoryRoot(t)
	goMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{
		"github.com/sqlc-dev/sqlc/cmd/sqlc",
		"github.com/pressly/goose/v3/cmd/goose",
		"github.com/golangci/golangci-lint/v2/cmd/golangci-lint",
		"golang.org/x/vuln/cmd/govulncheck",
		"github.com/riverqueue/river/cmd/river",
	} {
		if !strings.Contains(string(goMod), tool) {
			t.Errorf("go.mod tool directive is missing %q", tool)
		}
	}
	config, err := os.ReadFile(filepath.Join(root, ".golangci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{
		"- depguard",
		"- forbidigo",
		"huma\\.Register",
		"Begin(Tx)?",
		"time\\.Now",
		"authz_pure:",
		"principal_plane:",
		"server_plane:",
		"ops_plane:",
	} {
		if !strings.Contains(string(config), rule) {
			t.Errorf(".golangci.yml is missing boundary rule %q", rule)
		}
	}
}

func TestCIChecksMinimumAndLatestPostgresImages(t *testing.T) {
	root := repositoryRoot(t)
	workflow, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "check.yml"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(workflow)
	for _, required := range []string{
		"EVENREL_TEST_POSTGRES_IMAGE: postgres:${{ matrix.postgres }}-alpine",
		"postgres: [17, 18]",
		"run: make check",
		"run: go test -tags browser -race ./cmd/evenrel -run '^TestHostedOIDCPasskeyThroughPublicProcess$' -count=1",
		"run: go test -tags 'browser distribution' -race ./cmd/evenrel -run '^TestHostedDistributionThroughPublicProcess$' -count=1",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("CI workflow is missing %q", required)
		}
	}
}

func TestAgentsGuideMapsChangesToSourcesAndVerification(t *testing.T) {
	root := repositoryRoot(t)
	guide, err := os.ReadFile(filepath.Join(root, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(guide)
	for _, required := range []string{
		"README.md#run-locally",
		"go.mod",
		"openapi/principal.json",
		"openapi/ops.json",
		"openapi/server.json",
		"migrations/",
		"internal/<domain>/queries/",
		"route.Register",
		"make gen",
		"make check",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("AGENTS.md is missing change-map entry %q", required)
		}
	}
}

func TestPublicDocumentationLinksResolveInOneCheckout(t *testing.T) {
	root := repositoryRoot(t)
	var files []string
	docs := make(map[string]bool)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "node_modules" || (path != root && strings.HasPrefix(entry.Name(), ".") && entry.Name() != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		switch filepath.Ext(path) {
		case ".md":
			docs[entry.Name()] = true
			files = append(files, path)
		case ".go", ".sql", ".yml", ".yaml", ".ts", ".py":
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Comments and CLI help can reference a guide without a Markdown link.
	guide := regexp.MustCompile(`\b[\w.-]+\.md\b`)
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range guide.FindAllString(string(data), -1) {
			if !docs[name] {
				t.Errorf("%s references an unavailable guide: %s", file, name)
			}
		}
		if filepath.Ext(file) != ".md" {
			continue
		}
		for _, match := range link.FindAllStringSubmatch(string(data), -1) {
			target, _, _ := strings.Cut(match[1], "#")
			if target == "" || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			dest := filepath.Join(filepath.Dir(file), target)
			rel, err := filepath.Rel(root, dest)
			if err != nil || !filepath.IsLocal(rel) || strings.HasPrefix(target, "/") || strings.ContainsAny(target, ":\\") {
				t.Errorf("%s links outside the repository: %s", file, target)
				continue
			}
			if _, err := os.Stat(dest); err != nil {
				t.Errorf("%s has a missing link target: %s", file, target)
			}
		}
	}
}

func TestRouteDeclarationsUseCompileTimeConstructor(t *testing.T) {
	root := repositoryRoot(t)
	var compositeLiterals []string
	needle := "route." + "Spec{"
	err := filepath.Walk(filepath.Join(root, "internal"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || filepath.Ext(path) != ".go" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), needle) {
			compositeLiterals = append(compositeLiterals, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(compositeLiterals) != 0 {
		t.Fatalf("route.Spec composite literals bypass NewSpec: %v", compositeLiterals)
	}
	routeSource, err := os.ReadFile(filepath.Join(root, "internal", "route", "route.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(routeSource), "func NewSpec(name, method, path string, plane Plane, permission string, subjects []Subject") {
		t.Fatal("route.NewSpec does not require all declaration fields")
	}
}

func TestMakeDevUsesDockerComposeDevelopmentStack(t *testing.T) {
	root := repositoryRoot(t)
	makefile, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	compose, err := os.ReadFile(filepath.Join(root, "docker-compose.dev.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"dev:", "docker compose -f docker-compose.dev.yml up --build"} {
		if !strings.Contains(string(makefile), required) {
			t.Errorf("Makefile is missing dev entry %q", required)
		}
	}
	for _, required := range []string{"postgres:17-alpine", "condition: service_healthy", "evenrel migrate", "EVENREL_ENVIRONMENT: development"} {
		if !strings.Contains(string(compose), required) {
			t.Errorf("development compose file is missing %q", required)
		}
	}
	for _, port := range []string{"8080", "8081", "8082", "8090"} {
		if !strings.Contains(string(compose), `"127.0.0.1:`+port+`:`+port+`"`) {
			t.Errorf("development listener %s needs a loopback host binding", port)
		}
	}
}

func TestTestDBUsesDockerTemplateDatabaseClones(t *testing.T) {
	root := repositoryRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "internal", "testdb", "testdb.go"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	for _, required := range []string{
		"testcontainers-go/modules/postgres",
		"postgres.Run(ctx, image",
		"EVENREL_TEST_POSTGRES_IMAGE",
		"CREATE DATABASE ",
		" TEMPLATE ",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("test database harness is missing %q", required)
		}
	}
}

func TestRepositoryPublishesLicenseAndSecurityPolicy(t *testing.T) {
	root := repositoryRoot(t)
	license, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(license), "Apache License") || !strings.Contains(string(license), "END OF TERMS AND CONDITIONS") {
		t.Fatal("LICENSE is not the Apache-2.0 text")
	}
	security, err := os.ReadFile(filepath.Join(root, "SECURITY.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"GitHub Security", "Advisory", "3 business days", "7 business days", "14 days"} {
		if !strings.Contains(string(security), required) {
			t.Errorf("SECURITY.md is missing %q", required)
		}
	}
}

func TestGeneratedOpenAPIDocumentsAreCommitted(t *testing.T) {
	root := repositoryRoot(t)
	for _, name := range []string{"principal.json", "server.json", "ops.json"} {
		path := filepath.Join(root, "openapi", name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var document struct {
			OpenAPI string                     `json:"openapi"`
			Info    map[string]json.RawMessage `json:"info"`
			Paths   map[string]json.RawMessage `json:"paths"`
		}
		if err := json.Unmarshal(data, &document); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		if document.OpenAPI != "3.1.0" {
			t.Errorf("%s OpenAPI version = %q, want 3.1.0", name, document.OpenAPI)
		}
		if len(document.Info) == 0 {
			t.Errorf("%s is missing the OpenAPI info object", name)
		}
		if len(document.Paths) == 0 {
			t.Errorf("%s contains no generated paths", name)
		}
	}
}

func TestGeneratedOpenAPIRateLimits(t *testing.T) {
	for _, name := range []string{"principal", "server", "ops"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(repositoryRoot(t), "openapi", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			type reference struct {
				Ref string `json:"$ref"`
			}
			type response struct {
				Headers map[string]struct {
					Required bool
					Schema   struct{ Type, Pattern string }
				}
				Content map[string]struct {
					Schema struct {
						Required   []string
						Properties map[string]reference
					}
				}
			}
			var doc struct {
				Components struct{ Responses map[string]response }
				Paths      map[string]map[string]struct{ Responses map[string]reference }
			}
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			limited := doc.Components.Responses["RateLimited"]
			header := limited.Headers["Retry-After"]
			body := limited.Content["application/json"].Schema
			if !header.Required || header.Schema.Type != "string" || header.Schema.Pattern != "^[0-9]+$" ||
				len(body.Required) != 1 || body.Required[0] != "error" || body.Properties["error"].Ref != "#/components/schemas/Error" {
				t.Fatal("the rate limit response needs Retry-After seconds and the standard error envelope")
			}
			for path, methods := range doc.Paths {
				for method, operation := range methods {
					if operation.Responses["429"].Ref != "#/components/responses/RateLimited" {
						t.Errorf("%s %s does not declare its transport limit", method, path)
					}
				}
			}
		})
	}
}

func TestIntegrationSkillsReferencePublishedOperations(t *testing.T) {
	root := repositoryRoot(t)
	type methods map[string]json.RawMessage
	contracts := make(map[string]map[string]methods)
	for _, plane := range []string{"principal", "server", "ops"} {
		data, err := os.ReadFile(filepath.Join(root, "openapi", plane+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var document struct {
			Paths map[string]methods `json:"paths"`
		}
		if err := json.Unmarshal(data, &document); err != nil {
			t.Fatal(err)
		}
		contracts[plane] = document.Paths
	}
	operation := regexp.MustCompile("`(GET|POST|PATCH|PUT|DELETE) (/[^`? ]+)(?:[?][^`]*)?`")
	for _, skill := range []string{"evenrel-app", "evenrel-admin", "evenrel-plugin"} {
		t.Run(skill, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(root, "skills", skill, "SKILL.md"))
			if err != nil {
				t.Fatal(err)
			}
			examples := operation.FindAllStringSubmatch(string(data), -1)
			if len(examples) == 0 {
				t.Fatal("missing HTTP operation examples")
			}
			for _, example := range examples {
				method, path := strings.ToLower(example[1]), example[2]
				plane := "principal"
				switch {
				case strings.HasPrefix(path, "/ops/"):
					plane = "ops"
				case strings.HasPrefix(path, "/server/"):
					plane = "server"
				}
				if contracts[plane][path][method] == nil {
					t.Errorf("%s is missing from the %s OpenAPI document", example[0], plane)
				}
				if !strings.Contains(string(data), "](../../openapi/"+plane+".json)") {
					t.Errorf("%s needs a link to the %s OpenAPI document", example[0], plane)
				}
			}
		})
	}
}

func TestSQLCUsesMigrationSchemaAndGeneratedDBOutput(t *testing.T) {
	root := repositoryRoot(t)
	config, err := os.ReadFile(filepath.Join(root, "sqlc.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(config)
	for _, required := range []string{
		"schema: \"migrations\"",
		"out: \"internal/db\"",
		"internal/account/queries",
		"internal/session/queries",
		"internal/space/queries",
		"internal/audit/queries",
		"internal/application/queries",
		"internal/agent",
		"internal/factor",
		"internal/member",
		"internal/grant",
		"internal/store",
		"internal/operator/queries",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("sqlc.yaml is missing %q", required)
		}
	}
	for _, path := range []string{
		"internal/db/db.go",
		"internal/db/models.go",
		"internal/db/queries.sql.go",
	} {
		if _, err := os.Stat(filepath.Join(root, path)); err != nil {
			t.Errorf("generated sqlc output %s is missing: %v", path, err)
		}
	}
}

func TestSQLCGeneratesQueriesIntoDomainDBPackages(t *testing.T) {
	root := repositoryRoot(t)
	config, err := os.ReadFile(filepath.Join(root, "sqlc.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(config)
	for _, domain := range []string{
		"account", "session", "space", "audit", "application", "agent", "factor",
		"member", "grant", "authorization", "store", "operator", "invitation", "approval", "idempotency", "enterprise",
	} {
		path := "internal/" + domain + "/db"
		if !strings.Contains(source, "out: \""+path+"\"") {
			t.Errorf("sqlc.yaml is missing domain output %q", path)
		}
		if _, err := os.Stat(filepath.Join(root, path, "db.go")); err != nil {
			t.Errorf("generated domain sqlc output %s/db.go is missing: %v", path, err)
		}
	}
}

func TestSchemaSnapshotContainsMigrationDerivedAuthorizationTables(t *testing.T) {
	root := repositoryRoot(t)
	snapshot, err := os.ReadFile(filepath.Join(root, "schema", "schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(snapshot)
	for _, required := range []string{
		"CREATE TABLE permissions",
		"status text NOT NULL DEFAULT 'active'",
		"CREATE TABLE IF NOT EXISTS authorization_grants",
		"CREATE TABLE audit_logs",
		"CREATE TABLE idempotency_keys",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("schema snapshot is missing %q", required)
		}
	}
}

func TestOnlyStoreOwnsTransactionEntry(t *testing.T) {
	root := repositoryRoot(t)
	internalRoot := filepath.Join(root, "internal")
	err := filepath.Walk(internalRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") || strings.Contains(path, string(filepath.Separator)+"store"+string(filepath.Separator)) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		source := string(data)
		if strings.Contains(source, "Begin(") || strings.Contains(source, "BeginTx(") {
			t.Errorf("%s opens a transaction directly; use store.InTx", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			return root
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatal("could not find repository root")
		}
		root = parent
	}
}
