package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/plystra/auth/internal/route"
)

func TestVerifyCommandChecksOnlyFreshRegistrations(t *testing.T) {
	t.Setenv("PLYSTRA_AUTH_DATABASE_URL", "")
	var previous string
	for range 2 {
		start := len(route.Specs())
		var out bytes.Buffer
		cmd := verifyCommand()
		cmd.SetArgs([]string{"--json"})
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		var report routeReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		specs := route.Specs()[start:]
		if report.Scope != "route_declarations" || report.Integration != "not_checked" || report.Routes != len(specs) {
			t.Fatalf("wrong verification scope or count: %+v", report)
		}
		want := map[string]route.Plane{
			"auth.sign_up": route.Principal, "oauth.token": route.Principal, "scim.groups": route.Principal,
			"jwks": route.Principal, "authz.check": route.Server, "ops.auth.sign_in": route.Ops,
		}
		for _, spec := range specs {
			if plane, ok := want[spec.Name]; ok && spec.Plane == plane {
				delete(want, spec.Name)
			}
			report.Planes[spec.Plane]--
		}
		if len(want) != 0 || len(report.Planes) != 3 || report.Planes[route.Principal] != 0 || report.Planes[route.Server] != 0 || report.Planes[route.Ops] != 0 {
			t.Fatalf("missing operations %v, plane count differences %v", want, report.Planes)
		}
		if previous != "" && previous != out.String() {
			t.Fatal("previous registrations changed the next report")
		}
		previous = out.String()
	}
}

func TestVerifyRouteDeclarationsRejectsEmptyAndPanickingRegistration(t *testing.T) {
	for _, register := range []func() (*route.Mux, *route.Mux, *route.Mux){
		func() (*route.Mux, *route.Mux, *route.Mux) { return route.NewMux(), route.NewMux(), route.NewMux() },
		func() (*route.Mux, *route.Mux, *route.Mux) { panic("internal diagnostic") },
	} {
		report, err := verifyRouteDeclarations(register)
		if err == nil || strings.Contains(err.Error(), "internal diagnostic") || report.Routes != 0 || report.Planes != nil {
			t.Fatalf("unexpected registration result: %+v, %v", report, err)
		}
	}
}
