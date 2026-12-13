package ops

import (
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/internal/route"
)

func TestOpsAuditExportDeclaresCapabilityAndDownloadTypes(t *testing.T) {
	api := humago.New(http.NewServeMux(), route.HumaConfig("audit export test", "1.0.0"))
	(&API{}).Register(api)
	const path = "/ops/v1/audit-exports"
	for _, spec := range route.Specs() {
		if spec.Name != "ops.audit.export" {
			continue
		}
		if spec.Method != http.MethodGet || spec.Path != path || spec.Plane != route.Ops ||
			spec.Permission != "ops:audit:read" || spec.StepUp || !spec.NonJSON ||
			len(spec.Subjects) != 1 || spec.Subjects[0] != route.Human {
			t.Fatal("audit download route declaration does not match the operations contract")
		}
		response := api.OpenAPI().Paths[path].Get.Responses["200"]
		if response.Content["text/csv"] == nil || response.Content["application/x-ndjson"] == nil ||
			response.Content["application/json"] != nil || response.Headers["X-Next-Cursor"] == nil {
			t.Fatal("audit download OpenAPI does not describe both formats and pagination")
		}
		return
	}
	t.Fatal("audit export route is not registered")
}

func TestUserDispositionRoutesDeclareHumanOperatorStepUpAndCapability(t *testing.T) {
	api := &API{}
	api.Register(humago.New(http.NewServeMux(), route.HumaConfig("ops test", "1.0.0")))
	want := map[string]struct {
		method string
		path   string
	}{
		"ops.users.suspend":                {"POST", "/ops/v1/users/{id}/suspend"},
		"ops.users.sign_out_all":           {"POST", "/ops/v1/users/{id}/sign-out-all"},
		"ops.users.require_password_reset": {"POST", "/ops/v1/users/{id}/require-password-reset"},
	}
	for _, spec := range route.Specs() {
		expected, ok := want[spec.Name]
		if !ok {
			continue
		}
		if spec.Method != expected.method || spec.Path != expected.path || spec.Permission != "ops:users:manage" || !spec.StepUp || len(spec.Subjects) != 1 || spec.Subjects[0] != route.Human {
			t.Fatalf("user disposition route %q = %+v", spec.Name, spec)
		}
		delete(want, spec.Name)
	}
	if len(want) != 0 {
		t.Fatalf("user disposition routes missing: %v", want)
	}
}
