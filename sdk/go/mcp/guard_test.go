package evenrelmcp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	evenrel "github.com/evenrel/evenrel/sdk/go"
	evenrelmcp "github.com/evenrel/evenrel/sdk/go/mcp"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPAuthorizationOrderAndFailureResults(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := jwk.Import(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if public.Set("kid", "one") != nil || public.Set("use", "sig") != nil || public.Set("alg", jwa.ES256()) != nil {
		t.Fatal("invalid public key")
	}
	resource := evenrel.Resource{Type: "invoice", ID: "inv_1", SpaceID: "spc_1", GroupID: "grp_1"}
	for _, tc := range []struct {
		name, code, order string
	}{
		{"missing", "UNAUTHENTICATED", ""},
		{"duplicate", "UNAUTHENTICATED", ""},
		{"user", "UNAUTHENTICATED", "keys"},
		{"wrong-audience", "UNAUTHENTICATED", "keys"},
		{"keys-down", "UNAVAILABLE", "keys"},
		{"resolver-error", "RESOURCE_UNAVAILABLE", "keys resolve"},
		{"missing-space", "RESOURCE_UNAVAILABLE", "keys resolve"},
		{"denied", "NO_MATCHING_PERMISSION", "keys resolve check"},
		{"malformed-denial", "UNAVAILABLE", "keys resolve check"},
		{"unavailable", "UNAVAILABLE", "keys resolve check"},
		{"required", "APPROVAL_REQUIRED", "keys resolve check approval"},
		{"wrong-approval", "APPROVAL_UNAVAILABLE", "keys resolve check approval"},
		{"pending", "APPROVAL_PENDING", "keys resolve check"},
		{"allowed", "", "keys resolve check execute"},
		{"operation-error", "EXECUTION_FAILED", "keys resolve check execute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var steps []string
			record := func(step string) {
				mu.Lock()
				defer mu.Unlock()
				steps = append(steps, step)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/.well-known/jwks.json" {
					record("keys")
					if r.Header.Get("Authorization") != "" {
						t.Error("credentials on JWKS request")
					}
					if tc.name == "keys-down" {
						w.WriteHeader(503)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jwk.Key{public}})
					return
				}
				var input struct {
					evenrel.CheckRequest
					Digest string `json:"request_digest"`
				}
				if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test-application-key" ||
					json.NewDecoder(r.Body).Decode(&input) != nil || input.Subject.Token == "" ||
					input.Resource != resource || input.Action != "invoice:approve" {
					t.Error("authorization request lost identity, action or authoritative resource")
					w.WriteHeader(400)
					return
				}
				switch r.URL.Path {
				case "/server/v1/authz/check":
					record("check")
					switch tc.name {
					case "unavailable":
						w.WriteHeader(503)
					case "denied", "malformed-denial", "pending", "required", "wrong-approval":
						code := map[string]string{"denied": "NO_MATCHING_PERMISSION", "malformed-denial": "private failure details",
							"pending": "APPROVAL_PENDING", "required": "APPROVAL_REQUIRED", "wrong-approval": "APPROVAL_REQUIRED"}[tc.name]
						_, _ = fmt.Fprintf(w, `{"data":{"decision":"deny","decision_id":"dec_1","policy_version":"4","deny_code":%q}}`, code)
					default:
						_, _ = fmt.Fprint(w, `{"data":{"decision":"allow","decision_id":"dec_1","policy_version":"5"}}`)
					}
				case "/server/v1/approvals":
					record("approval")
					if len(input.Digest) != 64 {
						t.Error("missing approval digest")
					}
					target := resource
					if tc.name == "wrong-approval" {
						target.GroupID = "grp_2"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
						"id": "apr_01J00000000000000000000000", "kind": "business", "status": "pending",
						"agent_member_id": "mem_agent", "action": "invoice:approve", "resource": target,
						"request_digest": input.Digest, "created_at": time.Now(), "expires_at": time.Now().Add(time.Hour),
					}})
				default:
					t.Error("unrecognized endpoint")
				}
			}))
			t.Cleanup(server.Close)
			guard, err := evenrelmcp.New(evenrel.Config{Issuer: server.URL, ServerURL: server.URL,
				ClientID: "invoice", APIKey: "test-application-key", Transport: server.Client().Transport})
			if err != nil {
				t.Fatal(err)
			}
			kind, aud := "agent", "invoice"
			if tc.name == "user" {
				kind = "user"
			}
			if tc.name == "wrong-audience" {
				aud = "another"
			}
			payload, err := json.Marshal(map[string]any{"sub": "mem_agent", "mid": "mem_agent", "typ": kind,
				"aud": aud, "iss": server.URL, "jti": "jti_1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			headers := jws.NewHeaders()
			if headers.Set("typ", "at+jwt") != nil || headers.Set("kid", "one") != nil {
				t.Fatal("cannot set headers")
			}
			raw, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
			if err != nil {
				t.Fatal(err)
			}
			auth := http.Header{}
			if tc.name != "missing" {
				auth.Set("Authorization", "Bearer "+string(raw))
			}
			if tc.name == "duplicate" {
				auth.Add("Authorization", "Bearer "+string(raw))
			}
			req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "invoices.approve"},
				Extra: &mcp.RequestExtra{Header: auth}}
			type args struct {
				ID string `json:"invoice_id"`
			}
			handler := evenrelmcp.Wrap(guard, "invoice:approve",
				func(_ context.Context, in args) (evenrel.Resource, error) {
					record("resolve")
					if in.ID != resource.ID {
						t.Error("incorrect resource ID")
					}
					if tc.name == "resolver-error" {
						return evenrel.Resource{}, errors.New("private lookup details")
					}
					if tc.name == "missing-space" {
						return evenrel.Resource{Type: "invoice", ID: in.ID}, nil
					}
					return resource, nil
				}, func(_ context.Context, in args, res evenrel.Resource) (string, error) {
					record("execute")
					if res != resource || in.ID != res.ID {
						t.Error("execution did not receive checked resource")
					}
					if tc.name == "operation-error" {
						return "private result", errors.New("private operation details")
					}
					return "approved", nil
				})
			result, output, err := handler(t.Context(), req, args{ID: "inv_1"})
			mu.Lock()
			got := slices.Clone(steps)
			mu.Unlock()
			if strings.Join(got, " ") != tc.order || err != nil {
				t.Fatalf("steps=%v, expected %s", got, tc.order)
			}
			if tc.code == "" {
				if result != nil || output != "approved" {
					t.Fatal("expected result from authorized operation")
				}
				return
			}
			if result == nil || !result.IsError || result.Meta["com.plystra.evenrel/code"] != tc.code || output != "" {
				t.Fatalf("missing MCP error %s", tc.code)
			}
			if _, ok := result.Meta["com.plystra.evenrel/approvalId"]; ok != (tc.name == "required") {
				t.Error("approval reference present on unexpected result")
			}
			data, err := json.Marshal(result)
			if err != nil || bytes.Contains(data, raw) || bytes.Contains(data, []byte("test-application-key")) || bytes.Contains(data, []byte("private")) {
				t.Error("tool error contains credential or private information")
			}
		})
	}
}
