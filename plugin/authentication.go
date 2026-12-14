package plugin

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Identity describes a successfully authenticated upstream user. Only the
// (approved identity source, Subject) pair identifies a User. Email and Name
// are optional profile hints and must never trigger account linking.
type Identity struct {
	Subject       string
	Email         string
	Name          string
	EmailVerified bool
}

var (
	errRequest      = errors.New("invalid authentication request")
	errIdentity     = errors.New("invalid authentication provider identity")
	randomPattern   = regexp.MustCompile(`^[A-Za-z0-9._~-]{22,512}$`)
	verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	subjectPattern  = regexp.MustCompile(`^[!-~]{1,255}$`)
)

func (m Manifest) config(clientID, redirectURI, nonce, verifier string) (*oauth2.Config, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if !cleanText(clientID, 512) || !verifierPattern.MatchString(verifier) ||
		m.Protocol == "oidc" && (!randomPattern.MatchString(nonce) || nonce == verifier) {
		return nil, errRequest
	}
	u, err := url.Parse(redirectURI)
	if err != nil || u.Hostname() == "" || u.Path == "" || !validPath(u.Path) ||
		redirectURI != u.Scheme+"://"+u.Host+u.Path {
		return nil, errRequest
	}
	loopback := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && (!loopback || u.Scheme != "http") {
		return nil, errRequest
	}
	return &oauth2.Config{
		ClientID: clientID, RedirectURL: redirectURI, Scopes: m.Scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL: m.AuthorizationEndpoint, TokenURL: m.TokenEndpoint,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}, nil
}

// AuthorizationURL starts the authorization code flow. The host supplies
// independent random state, OIDC nonce and PKCE verifier, and binds them to
// the browser, installation, configuration and exact per-source callback.
func (m Manifest) AuthorizationURL(clientID, redirectURI, state, nonce, verifier string) (string, error) {
	config, err := m.config(clientID, redirectURI, nonce, verifier)
	if err != nil {
		return "", err
	}
	if !randomPattern.MatchString(state) || state == verifier || state == nonce {
		return "", errRequest
	}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
	if m.Protocol == "oidc" {
		opts = append(opts, oidc.Nonce(nonce))
	}
	return config.AuthCodeURL(state, opts...), nil
}

// Exchange redeems a code only after the host has verified and consumed the
// browser-bound state. Never take the redirect URI or provider from callback
// parameters. No upstream token is returned to the caller.
func (m Manifest) Exchange(ctx context.Context, clientID, clientSecret, redirectURI, code, nonce, verifier string) (Identity, error) {
	return m.exchange(ctx, providerTransport(), clientID, clientSecret, redirectURI, code, nonce, verifier)
}

func (m Manifest) exchange(ctx context.Context, transport http.RoundTripper, clientID, clientSecret, redirectURI, code, nonce, verifier string) (Identity, error) {
	config, err := m.config(clientID, redirectURI, nonce, verifier)
	if err != nil {
		return Identity{}, err
	}
	if !cleanText(clientSecret, 4096) || !cleanText(code, 4096) {
		return Identity{}, errRequest
	}
	config.ClientSecret = clientSecret
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	client := &http.Client{
		Transport:     checkedTransport{manifest: m, base: transport},
		Timeout:       exchangeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx = oidc.ClientContext(ctx, client)
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil || !strings.EqualFold(token.TokenType, "bearer") || !cleanText(token.AccessToken, 8192) {
		return Identity{}, errProvider
	}
	if m.Protocol == "oidc" {
		return m.oidcIdentity(ctx, token, clientID, nonce)
	}
	return m.oauthIdentity(ctx, client, token.AccessToken)
}

func (m Manifest) oidcIdentity(ctx context.Context, token *oauth2.Token, clientID, nonce string) (Identity, error) {
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return Identity{}, errIdentity
	}
	keys := oidc.NewRemoteKeySet(ctx, m.JWKSURI)
	verifier := oidc.NewVerifier(m.Issuer, keys, &oidc.Config{
		ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256},
	})
	id, err := verifier.Verify(ctx, raw)
	if err != nil || id.Issuer != m.Issuer || !subjectPattern.MatchString(id.Subject) ||
		len(id.Audience) != 1 || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 ||
		id.IssuedAt.IsZero() || id.IssuedAt.After(time.Now().Add(time.Minute)) || !id.IssuedAt.Before(id.Expiry) ||
		(id.AccessTokenHash != "" && id.VerifyAccessToken(token.AccessToken) != nil) {
		return Identity{}, errIdentity
	}
	var claims struct {
		Party    string          `json:"azp"`
		Name     string          `json:"name"`
		Email    string          `json:"email"`
		Verified json.RawMessage `json:"email_verified"`
	}
	var payload json.RawMessage
	if id.Claims(&payload) != nil || !decodeIdentity(payload, &claims) || claims.Party != "" && claims.Party != clientID {
		return Identity{}, errIdentity
	}
	result := Identity{Subject: id.Subject}
	result.setName(claims.Name)
	result.setEmail(claims.Email, string(claims.Verified) == "true" || string(claims.Verified) == `"true"`)
	return result, nil
}

func (m Manifest) oauthIdentity(ctx context.Context, client *http.Client, accessToken string) (Identity, error) {
	var user struct {
		ID   uint64 `json:"id"`
		Name string `json:"name"`
	}
	raw, err := readProfile(ctx, client, m.UserEndpoint, accessToken)
	if err != nil || !decodeIdentity(raw, &user) || user.ID == 0 {
		return Identity{}, errIdentity
	}
	result := Identity{Subject: strconv.FormatUint(user.ID, 10)}
	result.setName(user.Name)
	if m.EmailsEndpoint != "" {
		// An unavailable email API must never prevent authentication.
		var emails []json.RawMessage
		raw, err := readProfile(ctx, client, m.EmailsEndpoint, accessToken)
		if err == nil && json.Unmarshal(raw, &emails) == nil {
			for _, entry := range emails {
				var candidate struct {
					Email    string `json:"email"`
					Verified bool   `json:"verified"`
					Primary  bool   `json:"primary"`
				}
				if decodeIdentity(entry, &candidate) && candidate.Primary && candidate.Verified {
					result.setEmail(candidate.Email, true)
					break
				}
			}
		}
	}
	return result, nil
}

func readProfile(ctx context.Context, client *http.Client, endpoint, accessToken string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errProvider
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errProvider
	}
	defer func() { _ = resp.Body.Close() }()
	return io.ReadAll(resp.Body)
}

// encoding/json otherwise matches struct fields case-insensitively and lets
// later duplicates replace earlier identity or verification claims.
func decodeIdentity(data []byte, out any) bool {
	if !utf8.Valid(data) || !json.Valid(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool)
	var ignored json.RawMessage
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || decoder.Decode(&ignored) != nil {
			return false
		}
		seen[name] = true
		for _, field := range []string{"id", "iss", "aud", "sub", "nonce", "azp", "exp", "iat", "nbf", "at_hash", "name", "email", "email_verified", "primary", "verified"} {
			if name != field && strings.EqualFold(name, field) {
				return false
			}
		}
	}
	return json.Unmarshal(data, out) == nil
}

func cleanText(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && utf8.ValidString(s) &&
		strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (id *Identity) setName(name string) {
	if cleanText(name, 256) {
		id.Name = name
	}
}

func (id *Identity) setEmail(email string, verified bool) {
	if cleanText(email, 254) {
		if parsed, err := mail.ParseAddress(email); err == nil && parsed.Address == email {
			id.Email = email
			id.EmailVerified = verified
		}
	}
}
