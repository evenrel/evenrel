// Independent MCP application and client for the PostgreSQL integration test.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"time"

	evenrel "github.com/evenrel/evenrel/sdk/go"
	evenrelmcp "github.com/evenrel/evenrel/sdk/go/mcp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearer struct{ token evenrel.Credential }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Header.Set("Authorization", "Bearer "+string(b.token))
	return http.DefaultTransport.RoundTrip(req)
}

type input struct {
	InvoiceID string `json:"invoice_id"`
}

type output struct {
	Approved string `json:"approved"`
}

func main() {
	var config struct {
		Endpoint, Issuer, ClientID, SpaceID string
		Token, APIKey                       evenrel.Credential
	}
	if json.NewDecoder(os.Stdin).Decode(&config) != nil {
		fail("invalid configuration")
	}
	guard, err := evenrelmcp.New(evenrel.Config{
		ServerURL: config.Endpoint, Issuer: config.Issuer, ClientID: config.ClientID, APIKey: config.APIKey,
		JWKSURL: config.Endpoint + "/.well-known/jwks.json",
	})
	if err != nil {
		fail("invalid guard")
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "invoice-server", Version: "1.0.0"}, nil)
	var calls atomic.Int32
	resolve := func(_ context.Context, args input) (evenrel.Resource, error) {
		if args.InvoiceID != "inv_one" {
			return evenrel.Resource{}, errors.New("no matching invoice")
		}
		return evenrel.Resource{Type: "invoice", ID: args.InvoiceID, SpaceID: config.SpaceID}, nil
	}
	approve := func(_ context.Context, args input, target evenrel.Resource) (output, error) {
		if target.ID != args.InvoiceID || target.SpaceID != config.SpaceID || calls.Add(1) != 1 {
			return output{}, errors.New("unexpected execution")
		}
		return output{Approved: target.ID}, nil
	}
	mcp.AddTool(server, &mcp.Tool{Name: "invoices.approve"}, evenrelmcp.Wrap(guard, "invoice:approve", resolve, approve))
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	endpoint := httptest.NewServer(handler)
	defer endpoint.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "invoice-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint.URL, HTTPClient: &http.Client{Transport: bearer{config.Token}},
		DisableStandaloneSSE: true, MaxRetries: -1,
	}, nil)
	if err != nil {
		fail("MCP client could not connect")
	}
	defer func() { _ = session.Close() }()
	var approvalID string
	for i, want := range []string{"RESOURCE_UNAVAILABLE", "UNAVAILABLE", "APPROVAL_UNAVAILABLE", "APPROVAL_REQUIRED", "APPROVAL_PENDING", "", "UNAUTHENTICATED"} {
		id := "inv_one"
		if i == 0 {
			id = "inv_missing"
		}
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "invoices.approve", Arguments: input{InvoiceID: id}})
		if err != nil || result == nil {
			fail(fmt.Sprintf("MCP call %d failed", i))
		}
		raw, err := json.Marshal(result)
		if err != nil || bytes.Contains(raw, []byte(config.Token)) || bytes.Contains(raw, []byte(config.APIKey)) {
			fail("unexpected response contents")
		}
		if want == "" {
			if result.IsError || !bytes.Contains(raw, []byte(`"approved":"inv_one"`)) || calls.Load() != 1 {
				fail("approved operation did not execute exactly once")
			}
			continue
		}
		if !result.IsError || result.Meta["com.plystra.evenrel/code"] != want || len(result.Content) != 1 {
			fail(fmt.Sprintf("expected MCP error %s at step %d", want, i))
		}
		if text, ok := result.Content[0].(*mcp.TextContent); !ok || text.Text != want || result.StructuredContent != nil {
			fail("incorrect refusal shape")
		}
		if want == "APPROVAL_REQUIRED" {
			approvalID, _ = result.Meta["com.plystra.evenrel/approvalId"].(string)
			if approvalID == "" {
				fail("missing approval reference")
			}
		}
		if (i < 5 && calls.Load() != 0) || (i > 5 && calls.Load() != 1) {
			fail("tool executed without current authorization")
		}
	}
	fmt.Print(approvalID)
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
