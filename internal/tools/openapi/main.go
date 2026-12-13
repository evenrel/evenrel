package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/evenrel/evenrel/examples/invoice-saas"
	"github.com/evenrel/evenrel/internal/plane/ops"
	"github.com/evenrel/evenrel/internal/plane/principal"
	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/evenrel/evenrel/internal/protocol"
	"github.com/evenrel/evenrel/internal/route"
)

func main() {
	_ = os.MkdirAll("openapi", 0755)
	write("principal", build(func(api huma.API) { (&principal.API{}).Register(api) }))
	write("server", build(func(api huma.API) { (&server.API{}).Register(api) }))
	write("ops", build(func(api huma.API) { (&ops.API{}).Register(api) }))
	mux := http.NewServeMux()
	api := humago.New(mux, route.HumaConfig("Invoice SaaS", "1.0.0"))
	(&invoicesaas.API{}).Register(api)
	b, err := json.MarshalIndent(api.OpenAPI(), "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("examples/invoice-saas/openapi.json", append(b, '\n'), 0644); err != nil {
		panic(err)
	}
}
func build(register func(huma.API)) *huma.OpenAPI {
	mux := http.NewServeMux()
	api := humago.New(mux, route.HumaConfig("EvenRel", "1.0.0"))
	// All three EvenRel listeners enforce limits before dispatch. The
	// separately served Invoice SaaS does not use that middleware.
	doc := api.OpenAPI()
	doc.Components.Responses = map[string]*huma.Response{
		"RateLimited": {
			Description: "Too many requests. Wait for the indicated number of seconds before trying again.",
			Headers: map[string]*huma.Param{
				"Retry-After": {
					Description: "Seconds remaining in the charged window, rounded up. Zero if the window has already closed.",
					Required:    true,
					Schema:      &huma.Schema{Type: huma.TypeString, Pattern: "^[0-9]+$"},
				},
			},
			Content: map[string]*huma.MediaType{
				"application/json": {Schema: &huma.Schema{
					Type: huma.TypeObject, Required: []string{"error"},
					Properties: map[string]*huma.Schema{"error": {Ref: "#/components/schemas/Error"}},
				}},
			},
		},
	}
	doc.OnAddOperation = append(doc.OnAddOperation, func(_ *huma.OpenAPI, op *huma.Operation) {
		op.Responses["429"] = &huma.Response{Ref: "#/components/responses/RateLimited"}
	})
	register(api)
	protocol.HTTP{Issuer: "https://issuer.example.test"}.Register(mux)
	return doc
}
func write(name string, v any) {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		panic(e)
	}
	if e = os.WriteFile(filepath.Join("openapi", name+".json"), append(b, '\n'), 0644); e != nil {
		panic(e)
	}
}
