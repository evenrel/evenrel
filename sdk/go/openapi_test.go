package evenrel_test

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	evenrel "github.com/evenrel/evenrel/sdk/go"
)

func TestGoSDKMatchesPublishedServerOpenAPI(t *testing.T) {
	type schema struct {
		Ref        string `json:"$ref"`
		Type       any
		Items      *schema
		Required   []string
		Properties map[string]schema
	}
	type body struct {
		Content map[string]struct{ Schema schema }
	}
	var contract struct {
		Components struct{ Schemas map[string]schema }
		Paths      map[string]struct {
			Post struct {
				OperationID string
				RequestBody body
				Responses   map[string]body
			}
		}
	}
	data, err := os.ReadFile("../../openapi/server.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatal(err)
	}
	const base = "#/components/schemas/"
	for _, op := range []struct{ path, id, request, response string }{
		{"authz/check", "authz.check", "CheckBody", "CheckOutputBody"},
		{"authz/batch-check", "authz.batch_check", "BatchCheckBody", "BatchCheckOutputBody"},
		{"approvals", "approvals.create", "ApprovalCreateInputBody", "ApprovalCreateOutputBody"},
	} {
		post := contract.Paths["/server/v1/"+op.path].Post
		if post.OperationID != op.id ||
			post.RequestBody.Content["application/json"].Schema.Ref != base+op.request ||
			post.Responses["200"].Content["application/json"].Schema.Ref != base+op.response {
			t.Errorf("server contract changed for %s", op.id)
		}
	}
	schemas := contract.Components.Schemas
	items := schemas["BatchCheckBody"].Properties["requests"].Items
	results := schemas["BatchCheckOutputBody"].Properties["data"].Items
	if items == nil || items.Ref != base+"CheckBody" || results == nil || results.Ref != base+"CheckDecision" ||
		schemas["CheckOutputBody"].Properties["data"].Ref != base+"CheckDecision" {
		t.Fatal("authorization envelope changed")
	}
	create := schemas["ApprovalCreateInputBody"]
	if create.Properties["subject"].Ref != base+"CheckSubject" || create.Properties["resource"].Ref != base+"CheckResource" ||
		create.Properties["request_digest"].Type != "string" || !slices.Contains(create.Required, "request_digest") ||
		schemas["ApprovalCreateOutputBody"].Properties["data"].Ref != base+"Request" {
		t.Fatal("approval envelope changed")
	}
	for _, key := range []string{"id", "kind", "agent_member_id", "action", "request_digest", "resource", "created_at", "expires_at", "status"} {
		if !slices.Contains(schemas["Request"].Required, key) {
			t.Errorf("approval result no longer requires %s", key)
		}
	}
	for name, value := range map[string]any{
		"CheckSubject": evenrel.Subject{}, "CheckResource": evenrel.Resource{},
		"CheckBody": evenrel.CheckRequest{}, "CheckDecision": evenrel.Decision{},
	} {
		spec := schemas[name]
		fields := reflect.VisibleFields(reflect.TypeOf(value))
		for _, field := range fields {
			key, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			property, ok := spec.Properties[key]
			if !ok || slices.Contains(spec.Required, key) == (options == "omitempty") {
				t.Errorf("%s.%s missing or optionality changed", name, key)
			}
			if field.Type.Kind() == reflect.String {
				if property.Type != "string" {
					t.Errorf("%s.%s is no longer a string", name, key)
				}
			} else if property.Ref != base+"Check"+field.Type.Name() {
				t.Errorf("%s.%s contract changed", name, key)
			}
		}
		for _, key := range spec.Required {
			if !slices.ContainsFunc(fields, func(field reflect.StructField) bool {
				return field.Tag.Get("json") == key
			}) {
				t.Errorf("missing required field %s.%s", name, key)
			}
		}
	}
}
