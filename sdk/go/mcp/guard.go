// Package evenrelmcp protects typed MCP tools with live EvenRel authorization.
package evenrelmcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	evenrel "github.com/evenrel/evenrel/sdk/go"
	"github.com/evenrel/evenrel/sdk/go/internal/authhttp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Guard shares signing keys across tools for one application.
type Guard struct {
	auth      *evenrel.Client
	approvals *authhttp.Client
}

func New(config evenrel.Config) (*Guard, error) {
	client, err := evenrel.New(config)
	if err != nil {
		return nil, err
	}
	return &Guard{auth: client, approvals: authhttp.New(config.ServerURL, string(config.APIKey), config.Transport)}, nil
}

var (
	reasonCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,79}$`)
	approvalID = regexp.MustCompile(`^apr_[0-9A-HJKMNP-TV-Z]{26}$`)
)

// Wrap binds one tool to a permission chosen by its server. Resolve must be a
// read-only lookup of authoritative resource facts, never a business mutation.
// Run receives those same facts only after an explicit live allow. A tool
// handling a mutable resource must still guard against subsequent changes.
func Wrap[In, Out any](g *Guard, permission string,
	resolve func(context.Context, In) (evenrel.Resource, error),
	run func(context.Context, In, evenrel.Resource) (Out, error),
) mcp.ToolHandlerFor[In, Out] {
	return func(ctx context.Context, request *mcp.CallToolRequest, input In) (*mcp.CallToolResult, Out, error) {
		var zero Out
		fail := func(code string) (*mcp.CallToolResult, Out, error) {
			return refusal(code, ""), zero, nil
		}
		if g == nil || g.auth == nil || resolve == nil || run == nil || strings.TrimSpace(permission) == "" {
			return fail("UNAVAILABLE")
		}
		if request == nil || request.Params == nil || request.Params.Name == "" || request.Extra == nil {
			return fail("UNAUTHENTICATED")
		}
		values := request.Extra.Header.Values("Authorization")
		if len(values) != 1 {
			return fail("UNAUTHENTICATED")
		}
		scheme, raw, ok := strings.Cut(values[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" {
			return fail("UNAUTHENTICATED")
		}
		token := evenrel.Credential(raw)
		identity, err := g.auth.VerifyAccessToken(ctx, token)
		if err != nil && !errors.Is(err, evenrel.ErrInvalidToken) {
			return fail("UNAVAILABLE")
		}
		if err != nil || identity.Type != "agent" {
			return fail("UNAUTHENTICATED")
		}
		resource, err := resolve(ctx, input)
		if err != nil || resource.Type == "" || resource.ID == "" || resource.SpaceID == "" {
			return fail("RESOURCE_UNAVAILABLE")
		}
		check := evenrel.CheckRequest{
			Subject: evenrel.Subject{Token: token}, Action: permission, Resource: resource,
		}
		decision, err := g.auth.Check(ctx, check)
		if err != nil {
			var status *evenrel.HTTPError
			if errors.As(err, &status) && status.Status == http.StatusUnauthorized {
				return fail("UNAUTHENTICATED")
			}
			return fail("UNAVAILABLE")
		}
		if !decision.Allowed() {
			if decision.DenyCode != "APPROVAL_REQUIRED" {
				return fail(decision.DenyCode)
			}
			id, err := g.requestApproval(ctx, identity.MemberID, check, request.Params.Name, input)
			if err != nil {
				return fail("APPROVAL_UNAVAILABLE")
			}
			return refusal(decision.DenyCode, id), zero, nil
		}
		if ctx.Err() != nil {
			return fail("UNAVAILABLE")
		}
		output, err := run(ctx, input, resource)
		if err != nil {
			return fail("EXECUTION_FAILED")
		}
		return nil, output, nil
	}
}

func refusal(code, id string) *mcp.CallToolResult {
	if !reasonCode.MatchString(code) {
		code = "UNAVAILABLE"
	}
	result := &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: code}},
		Meta:    mcp.Meta{"com.plystra.evenrel/code": code},
	}
	if id != "" {
		result.Meta["com.plystra.evenrel/approvalId"] = id
	}
	return result
}

func (g *Guard) requestApproval(ctx context.Context, memberID string, check evenrel.CheckRequest, tool string, args any) (string, error) {
	// Hash the typed business request only. Tokens and headers never enter
	// either the digest or the human-readable approval details.
	payload, err := json.Marshal(struct {
		Tool      string `json:"tool"`
		Arguments any    `json:"arguments"`
	}{tool, args})
	if err != nil {
		return "", evenrel.ErrInvalidRequest
	}
	digest := sha256.Sum256(payload)
	body := struct {
		evenrel.CheckRequest
		RequestDigest string `json:"request_digest"`
	}{check, hex.EncodeToString(digest[:])}
	var result struct {
		Data struct {
			ID       string           `json:"id"`
			Status   string           `json:"status"`
			Kind     string           `json:"kind"`
			Agent    string           `json:"agent_member_id"`
			Action   string           `json:"action"`
			Resource evenrel.Resource `json:"resource"`
			Digest   string           `json:"request_digest"`
			Created  time.Time        `json:"created_at"`
			Expires  time.Time        `json:"expires_at"`
			Reason   string           `json:"reason"`
		} `json:"data"`
	}
	if err := g.approvals.Post(ctx, "/server/v1/approvals", body, &result, 64<<10); err != nil {
		return "", err
	}
	a := result.Data
	if !approvalID.MatchString(a.ID) || a.Kind != "business" || a.Status != "pending" ||
		a.Agent != memberID || a.Action != check.Action || a.Resource != check.Resource ||
		a.Digest != body.RequestDigest || a.Created.IsZero() || !a.Expires.After(a.Created) || !a.Expires.After(time.Now()) {
		return "", evenrel.ErrUnavailable
	}
	return a.ID, nil
}
