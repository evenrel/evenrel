package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/protocol"
	"github.com/evenrel/evenrel/internal/secret"
)

var (
	verifySpaceID  = regexp.MustCompile(`^spc_[a-zA-Z0-9_-]{1,124}$`)
	verifyJWT      = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	verifyDecision = regexp.MustCompile(`^dec_[a-zA-Z0-9_-]{1,124}$`)
)

func verifyOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") || u.Path != "" && u.Path != "/" || u.RawPath != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()
}

func verificationFailure(scope, label, code, check, advice string) *apierr.Error {
	err := apierr.New(code, label+" verification failed at "+check+". "+advice)
	err.Details = map[string]string{
		"scope": scope, "check": check, "next_step": advice,
		"docs": "https://github.com/evenrel/evenrel#verify-a-checkout",
	}
	return err
}

type verificationFailureFunc func(string, string, string) *apierr.Error

func lookupAudit(ctx context.Context, client *http.Client, principal, space string, token secret.String, check string, query url.Values, fail verificationFailureFunc) (*audit.Event, *apierr.Error) {
	var page struct {
		Data       []audit.Event   `json:"data"`
		NextCursor string          `json:"next_cursor"`
		Error      json.RawMessage `json:"error"`
	}
	query.Set("limit", "2")
	endpoint := strings.TrimSuffix(principal, "/") + "/v1/spaces/" + space + "/audit-logs?" + query.Encode()
	if _, failure := verificationGET(ctx, client, endpoint, string(ids.New[ids.ID]("req")), token, http.StatusOK, check, &page, fail); failure != nil {
		return nil, failure
	}
	if page.Data == nil || page.Error != nil || len(page.Data) > 1 || page.NextCursor != "" {
		return nil, fail("VALIDATION_FAILED", check, "Return a single matching audit event without a continuation cursor.")
	}
	if len(page.Data) == 0 {
		return nil, nil
	}
	return &page.Data[0], nil
}

func verificationHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func readVerificationInput(input io.Reader, out any) bool {
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || len(raw) > limit || !protocol.ValidJSONObject(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(out) == nil
}

func verificationGET(ctx context.Context, client *http.Client, endpoint, requestID string, token secret.String, want int, check string, out any, fail verificationFailureFunc) (http.Header, *apierr.Error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fail("VALIDATION_FAILED", check, "Check the configured origin.")
	}
	req.Header.Set("X-Request-Id", requestID)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token.Value())
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fail("UNAVAILABLE", check, "Check connectivity and the trusted endpoint's TLS configuration.")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 500 {
		return nil, fail("UNAVAILABLE", check, "Restore availability of the application and EvenRel before retrying.")
	}
	if resp.StatusCode != want {
		return nil, fail("VALIDATION_FAILED", check, fmt.Sprintf("Expected HTTP %d, received %d. Check the origin, token audience and permissions.", want, resp.StatusCode))
	}
	const limit = 1 << 20
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit || mediaType != "application/json" || resp.Header.Get("X-Request-Id") != requestID ||
		token != "" && bytes.Contains(body, []byte(token.Value())) || !protocol.ValidJSONObject(body) || json.Unmarshal(body, out) != nil {
		return nil, fail("VALIDATION_FAILED", check, "Return a bounded JSON response with the original request ID and no credentials.")
	}
	return resp.Header, nil
}
