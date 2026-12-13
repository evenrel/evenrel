// Package authhttp handles the credential-bearing HTTP calls shared by the
// public client and optional SDK integrations.
package authhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrInvalidRequest = errors.New("evenrel: invalid request")
	ErrUnavailable    = errors.New("evenrel: cannot verify authority")
)

type Client struct {
	serverURL string
	key       string
	http      http.Client
}

func New(serverURL, key string, transport http.RoundTripper) *Client {
	return &Client{serverURL: strings.TrimRight(serverURL, "/"), key: key, http: http.Client{
		Timeout: 5 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Client) Get(ctx context.Context, endpoint string) ([]byte, error) {
	return c.request(ctx, endpoint, nil)
}

// HTTPError reports a non-successful authorization request. Never treat it as
// permission to act. A broken connection may follow a committed approval.
type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("evenrel: HTTP status %d", e.Status) }
func (e *HTTPError) Is(target error) bool {
	return target == ErrUnavailable && (e.Status >= 500 || e.Status == http.StatusTooManyRequests)
}

func (c *Client) request(ctx context.Context, endpoint string, body []byte) ([]byte, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, ErrInvalidRequest
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{Status: resp.StatusCode}
	}
	contentType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	jwks := body == nil && contentType == "application/jwk-set+json"
	if err != nil || (contentType != "application/json" && !jwks) {
		return nil, ErrUnavailable
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || !UnambiguousJSON(data) {
		return nil, ErrUnavailable
	}
	return data, nil
}

// encoding/json otherwise accepts a later field overwriting an earlier denial.
// Treat case variants as duplicates because Go matches struct tags case-insensitively.
func UnambiguousJSON(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var value func(int) bool
	value = func(depth int) bool {
		token, err := decoder.Token()
		if err != nil || depth > 32 {
			return false
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return true
		}
		seen := make(map[string]bool)
		for decoder.More() {
			if delim == '{' {
				field, err := decoder.Token()
				name, ok := field.(string)
				name = strings.ToUpper(strings.ToLower(name))
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
			}
			if !value(depth + 1) {
				return false
			}
		}
		_, err = decoder.Token()
		return err == nil
	}
	return value(0) && decoder.Decode(new(any)) == io.EOF
}

func (c *Client) Post(ctx context.Context, path string, input, output any, limit int) error {
	body, err := json.Marshal(input)
	if err != nil || len(body) > limit {
		return ErrInvalidRequest
	}
	data, err := c.request(ctx, c.serverURL+path, body)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(output) != nil {
		return ErrUnavailable
	}
	return nil
}
