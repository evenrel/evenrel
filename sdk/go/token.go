package evenrel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/evenrel/evenrel/sdk/go/internal/authhttp"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// Identity describes a verified access token. MemberID can be empty for an
// account without a selected member. It must never be inferred from Subject.
type Identity struct {
	Subject   string
	MemberID  string
	Type      string
	ExpiresAt time.Time
}

// VerifyAccessToken checks a raw access JWT for this application. A locally
// valid token may have been revoked. Use Check before every protected action.
func (c *Client) VerifyAccessToken(ctx context.Context, token Credential) (Identity, error) {
	if c.keys.gate == nil {
		return Identity{}, ErrInvalidRequest
	}
	raw := string(token)
	if len(raw) > 16384 || strings.Count(raw, ".") != 2 || strings.ContainsAny(raw, " \n\r\t") {
		return Identity{}, ErrInvalidToken
	}
	for _, part := range strings.Split(raw, ".")[:2] {
		data, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || !authhttp.UnambiguousJSON(data) {
			return Identity{}, ErrInvalidToken
		}
	}
	message, err := jws.ParseString(raw, jws.WithCompact())
	if err != nil || len(message.Signatures()) != 1 {
		return Identity{}, ErrInvalidToken
	}
	headers := message.Signatures()[0].ProtectedHeaders()
	algorithm, _ := headers.Algorithm()
	typ, _ := headers.Type()
	kid, _ := headers.KeyID()
	if algorithm != jwa.ES256() || typ != "at+jwt" || kid == "" || len(kid) > 128 ||
		headers.Has("crit") || headers.Has("b64") {
		return Identity{}, ErrInvalidToken
	}
	key, err := c.signingKey(ctx, kid)
	if err != nil {
		return Identity{}, err
	}
	claims, err := jwt.ParseString(raw, jwt.WithKey(jwa.ES256(), key), jwt.WithValidate(true),
		jwt.WithIssuer(c.config.Issuer), jwt.WithAudience(c.config.ClientID),
		jwt.WithRequiredClaim("exp"), jwt.WithRequiredClaim("iat"),
		jwt.WithRequiredClaim("sub"), jwt.WithRequiredClaim("jti"))
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	sub, _ := claims.Subject()
	id, _ := claims.JwtID()
	exp, _ := claims.Expiration()
	aud, _ := claims.Audience()
	var kind, member string
	if sub == "" || id == "" || len(aud) != 1 || claims.Get("typ", &kind) != nil ||
		(kind != "user" && kind != "agent") ||
		(claims.Has("mid") && (claims.Get("mid", &member) != nil || member == "")) ||
		kind == "agent" && member != sub {
		return Identity{}, ErrInvalidToken
	}
	return Identity{Subject: sub, MemberID: member, Type: kind, ExpiresAt: exp}, nil
}

type keyCache struct {
	gate              chan struct{}
	keys              map[string]*ecdsa.PublicKey
	expires, lastMiss time.Time
}

func (c *Client) signingKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	cache := &c.keys
	// One fetch per issuer at a time. Waiting callers can still cancel.
	select {
	case cache.gate <- struct{}{}:
		defer func() { <-cache.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	now := time.Now()
	if now.Before(cache.expires) && cache.keys[kid] != nil {
		return cache.keys[kid], nil
	}
	if now.Sub(cache.lastMiss) < time.Second {
		return nil, ErrInvalidToken
	}
	if now.Before(cache.expires) {
		cache.lastMiss = now
	}
	body, err := c.http.Get(ctx, c.config.JWKSURL)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	keys, err := publicKeys(body)
	if err != nil {
		return nil, err
	}
	if keys[kid] == nil {
		cache.lastMiss = now
	}
	cache.keys, cache.expires = keys, now.Add(5*time.Minute)
	if keys[kid] == nil {
		return nil, ErrInvalidToken
	}
	return keys[kid], nil
}

func publicKeys(body []byte) (map[string]*ecdsa.PublicKey, error) {
	set := jwk.NewSet()
	if json.Unmarshal(body, set) != nil || set.Len() == 0 || set.Len() > 32 {
		return nil, ErrUnavailable
	}
	keys := make(map[string]*ecdsa.PublicKey, set.Len())
	for i := 0; i < set.Len(); i++ {
		key, _ := set.Key(i)
		kid, _ := key.KeyID()
		algorithm, _ := key.Algorithm()
		use, _ := key.KeyUsage()
		var public ecdsa.PublicKey
		if kid == "" || len(kid) > 128 || keys[kid] != nil || algorithm != jwa.ES256() ||
			use != "sig" || key.Has("d") || key.Validate() != nil ||
			jwk.Export(key, &public) != nil || public.Curve != elliptic.P256() {
			return nil, ErrUnavailable
		}
		if _, err := public.Bytes(); err != nil {
			return nil, ErrUnavailable
		}
		keys[kid] = &public
	}
	return keys, nil
}
