// Package evenrel verifies EvenRel access tokens and checks current permissions
// on behalf of a trusted application backend. Never embed an API key in a browser.
package evenrel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/evenrel/evenrel/sdk/go/internal/authhttp"
)

var (
	ErrInvalidRequest = authhttp.ErrInvalidRequest
	ErrInvalidToken   = errors.New("evenrel: invalid access token")
	ErrUnavailable    = authhttp.ErrUnavailable
)

// Credential is redacted when formatted. A Subject marshals its token for the
// authorization endpoint, so never log serialized requests.
type Credential string

func (Credential) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[REDACTED]") }
func (Credential) LogValue() slog.Value       { return slog.StringValue("[REDACTED]") }

type Config struct {
	Issuer    string
	ClientID  string
	ServerURL string
	APIKey    Credential `json:"-"`
	// JWKSURL defaults to the issuer's /.well-known/jwks.json endpoint.
	JWKSURL string
	// Transport optionally supplies the application's trusted TLS configuration.
	Transport http.RoundTripper
}

// Client is safe for concurrent use. Reuse it across requests to share
// signing keys for this issuer. Never copy it after first use.
type Client struct {
	config Config
	http   *authhttp.Client
	keys   keyCache
}

func (*Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "evenrel.Client") }

func New(config Config) (*Client, error) {
	if config.JWKSURL == "" {
		config.JWKSURL = strings.TrimRight(config.Issuer, "/") + "/.well-known/jwks.json"
	}
	if strings.TrimSpace(config.ClientID) == "" || config.APIKey == "" ||
		strings.ContainsAny(string(config.APIKey), "\r\n\t ") {
		return nil, ErrInvalidRequest
	}
	for _, raw := range []string{config.Issuer, config.ServerURL, config.JWKSURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?#") {
			return nil, ErrInvalidRequest
		}
		local := u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()
		if u.Scheme != "https" && !local {
			return nil, ErrInvalidRequest
		}
	}
	return &Client{config: config, keys: keyCache{gate: make(chan struct{}, 1)},
		http: authhttp.New(config.ServerURL, string(config.APIKey), config.Transport)}, nil
}

// HTTPError reports the status code of an unsuccessful authorization request.
type HTTPError = authhttp.HTTPError

type Subject struct {
	Token    Credential `json:"token,omitempty"`
	MemberID string     `json:"member_id,omitempty"`
	UserID   string     `json:"user_id,omitempty"`
}

func (Subject) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

type Resource struct {
	Type          string `json:"type"`
	ID            string `json:"id"`
	SpaceID       string `json:"space_id,omitempty"`
	GroupID       string `json:"group_id,omitempty"`
	OwnerMemberID string `json:"owner_member_id,omitempty"`
}

type CheckRequest struct {
	Subject  Subject  `json:"subject"`
	Action   string   `json:"action"`
	Resource Resource `json:"resource"`
}

func (r CheckRequest) LogValue() slog.Value {
	return slog.GroupValue(slog.String("action", r.Action), slog.String("resource_type", r.Resource.Type))
}

func (r CheckRequest) valid() bool {
	s := r.Subject
	if r.Action == "" || r.Resource.Type == "" || r.Resource.ID == "" {
		return false
	}
	if s.Token != "" {
		return s.MemberID == "" && s.UserID == ""
	}
	return s.MemberID != "" || (s.UserID != "" && r.Resource.SpaceID != "")
}

type Decision struct {
	Decision      string `json:"decision"`
	DenyCode      string `json:"deny_code,omitempty"`
	DecisionID    string `json:"decision_id"`
	PolicyVersion string `json:"policy_version"`
}

// Allowed is false for the zero value, errors, denials and malformed decisions.
func (d Decision) Allowed() bool {
	return d.Decision == "allow" && d.DenyCode == "" && d.DecisionID != "" && d.PolicyVersion != ""
}

func (d Decision) valid() bool {
	return d.Allowed() || (d.Decision == "deny" && d.DenyCode != "" && d.DecisionID != "" && d.PolicyVersion != "")
}

// Check obtains a fresh decision. A check can consume a one-time approval,
// so the SDK never automatically retries it or reuses an earlier decision.
func (c *Client) Check(ctx context.Context, request CheckRequest) (Decision, error) {
	if !request.valid() {
		return Decision{}, ErrInvalidRequest
	}
	var response struct {
		Data Decision `json:"data"`
	}
	if err := c.http.Post(ctx, "/server/v1/authz/check", request, &response, 64<<10); err != nil {
		return Decision{}, err
	}
	if !response.Data.valid() {
		return Decision{}, ErrUnavailable
	}
	return response.Data, nil
}

type batchRequest struct {
	Requests []CheckRequest `json:"requests"`
}

// BatchCheck preserves request order and never returns partial results.
func (c *Client) BatchCheck(ctx context.Context, requests []CheckRequest) ([]Decision, error) {
	if len(requests) == 0 || len(requests) > 100 {
		return nil, ErrInvalidRequest
	}
	for _, request := range requests {
		if !request.valid() {
			return nil, ErrInvalidRequest
		}
	}
	var response struct {
		Data []Decision `json:"data"`
	}
	if err := c.http.Post(ctx, "/server/v1/authz/batch-check", batchRequest{requests}, &response, 256<<10); err != nil {
		return nil, err
	}
	if len(response.Data) != len(requests) {
		return nil, ErrUnavailable
	}
	for _, decision := range response.Data {
		if !decision.valid() {
			return nil, ErrUnavailable
		}
	}
	return response.Data, nil
}
