// Package pluginhost binds public authentication artifacts to operator-approved
// credentials, one-use browser flows and stable User identities.
package pluginhost

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/config"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/stepup"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/evenrel/evenrel/plugin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type Service struct {
	Store    *store.Store
	DataKey  secret.String
	StepUp   stepup.Consumer
	exchange func(plugin.Manifest, context.Context, string, string, string, string, string, string) (plugin.Identity, error)
}

type Provider struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Linked       bool   `json:"linked"`
	Status       string `json:"status,omitempty"`
	TrustedEmail bool   `json:"trusted_email"`
}
type Discovery struct {
	Providers   []Provider `json:"providers"`
	HasPassword bool       `json:"has_password"`
}

func (s *Service) Discover(ctx context.Context, user, base string) (Discovery, error) {
	out := Discovery{Providers: []Provider{}}
	if s == nil {
		return out, nil
	}
	q := s.Store.RequestQueries(ctx)
	rows, err := q.ListLoginProviders(ctx, db.ListLoginProvidersParams{UserID: user, CallbackBase: base})
	if err != nil {
		return out, err
	}
	for _, r := range rows {
		out.Providers = append(out.Providers, Provider{ID: r.ID.String(), Name: r.DisplayName, Linked: r.Linked, Status: r.Status, TrustedEmail: r.TrustEmail})
	}
	if user != "" {
		out.HasPassword, err = q.UserHasPassword(ctx, db.UserHasPasswordParams{ID: user})
	}
	return out, err
}

func invalid() error {
	return apierr.New("invalid_grant", "the provider request is invalid or expired")
}
func sourceID(id string) (pgtype.UUID, error) {
	var v pgtype.UUID
	if v.Scan(id) != nil || !v.Valid || v.String() != id {
		return v, invalid()
	}
	return v, nil
}
func CheckSource(ctx context.Context, q *db.Queries, id string, revision int64) error {
	key, err := sourceID(id)
	if err != nil {
		return err
	}
	_, err = q.CheckPluginSource(ctx, db.CheckPluginSourceParams{ID: key, Revision: revision})
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid()
	}
	return err
}
func release(ctx context.Context, q *db.Queries, row db.PluginSource) (plugin.Manifest, error) {
	r, err := q.GetPluginRelease(ctx, db.GetPluginReleaseParams{Publisher: row.Publisher, PluginID: row.PluginID, Version: row.Version})
	if err != nil {
		return plugin.Manifest{}, err
	}
	m, err := plugin.Verify(r.Manifest, row.Publisher, r.Signature)
	if err != nil || m.TrustDigest() != row.TrustDigest || m.Version != row.Version || m.ID != row.PluginID {
		return plugin.Manifest{}, invalid()
	}
	return m, nil
}
func (s *Service) aead() (cipher.AEAD, error) {
	key := []byte(s.DataKey.Value())
	if len(key) != 32 {
		return nil, apierr.New("UNAVAILABLE", "plugin encryption is unavailable")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func aad(key string) []byte { return []byte(config.StorageNamespace() + "plugin:" + key) }
func (s *Service) seal(scope string, value []byte) ([]byte, error) {
	a, err := s.aead()
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nil, value, aad(scope)), nil
}
func (s *Service) open(scope string, value []byte) ([]byte, error) {
	a, err := s.aead()
	if err != nil {
		return nil, err
	}
	plain, err := a.Open(nil, nil, value, aad(scope))
	if err != nil {
		return nil, invalid()
	}
	return plain, nil
}
func random() string {
	var data [32]byte
	rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}
func validRandom(value string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(b) == 32 && len(value) == 43
}
func hash(value string) []byte { sum := sha256.Sum256([]byte(value)); return sum[:] }
func callback(row db.PluginSource) string {
	return row.CallbackBase + "/" + row.ID.String() + "/callback"
}

type Start struct {
	RedirectURI          string        `json:"redirect_uri" minLength:"1" maxLength:"2048"`
	Binding              secret.String `json:"binding" minLength:"43" maxLength:"43"`
	AllowRegistration    bool          `json:"allow_registration,omitempty"`
	RequireVerifiedEmail bool          `json:"require_verified_email,omitempty"`
	InvitationToken      secret.String `json:"invitation_token,omitempty" maxLength:"2048"`
}
type Authorization struct {
	URL   string        `json:"authorization_url"`
	State secret.String `json:"state"`
}
type Callback struct {
	RedirectURI string        `json:"redirect_uri" minLength:"1" maxLength:"2048"`
	Binding     secret.String `json:"binding" minLength:"43" maxLength:"43"`
	State       secret.String `json:"state" minLength:"43" maxLength:"43"`
	Code        secret.String `json:"code" minLength:"1" maxLength:"4096"`
	Issuer      string        `json:"iss,omitempty" maxLength:"1024"`
}

// A public sign-in, a link to a specific session and a hosted OIDC interaction
// are distinct purposes even when they use the same provider callback.
type Purpose struct{ User, Session, Interaction string }
type challenge struct {
	Purpose                     Purpose
	Verifier, Nonce, Invitation secret.String
	AllowRegistration           bool
	RequireVerifiedEmail        bool
}

func (s *Service) BeginAuthentication(ctx context.Context, id string, p Purpose, in Start) (Authorization, error) {
	var out Authorization
	key, err := sourceID(id)
	if err != nil || s == nil || !validRandom(in.Binding.Value()) {
		return out, invalid()
	}
	state := random()
	flow := challenge{Purpose: p, Verifier: secret.New(random()), Nonce: secret.New(random()), Invitation: in.InvitationToken, AllowRegistration: in.AllowRegistration, RequireVerifiedEmail: in.RequireVerifiedEmail}
	raw, err := json.Marshal(flow)
	if err != nil {
		return out, err
	}
	payload, err := s.seal("request:"+id+":"+state, raw)
	if err != nil {
		return out, err
	}
	err = s.Store.InTx(ctx, func(q *db.Queries) error {
		row, err := q.GetPluginSource(ctx, db.GetPluginSourceParams{ID: key})
		if err != nil || row.Status != "enabled" || callback(row) != in.RedirectURI {
			return invalid()
		}
		if p.User != "" {
			proof, ok := stepup.RequirementFromContext(ctx)
			if !ok || proof.SessionID != p.Session || proof.Operation != "me.providers.link" || s.StepUp == nil {
				return apierr.New("STEP_UP_REQUIRED", "verify MFA before connecting a provider")
			}
			if err := s.StepUp.ConsumeStepUpTx(ctx, q); err != nil {
				return err
			}
		}
		m, err := release(ctx, q, row)
		if err != nil {
			return err
		}
		target, err := m.AuthorizationURL(row.ClientID, callback(row), state, flow.Nonce.Value(), flow.Verifier.Value())
		if err != nil {
			return invalid()
		}
		if err := q.ExpirePluginChallenges(ctx); err != nil {
			return err
		}
		if err := q.SavePluginChallenge(ctx, db.SavePluginChallengeParams{StateDigest: hash(state), SourceID: key, Revision: row.Revision, BindingDigest: hash(in.Binding.Value()), Payload: payload}); err != nil {
			return err
		}
		out = Authorization{target, secret.New(state)}
		return nil
	})
	return out, err
}
func (s *Service) Complete(ctx context.Context, id string, p Purpose, in Callback) (account.ExternalLogin, error) {
	var out account.ExternalLogin
	key, err := sourceID(id)
	if err != nil || s == nil || !validRandom(in.Binding.Value()) || !validRandom(in.State.Value()) || in.Code == "" {
		return out, invalid()
	}
	// DELETE ... RETURNING in autocommit mode. A failed exchange or a rolled-back
	// account transaction must never make this state reusable.
	q := s.Store.Queries()
	pending, err := q.ConsumePluginChallenge(ctx, db.ConsumePluginChallengeParams{StateDigest: hash(in.State.Value()), SourceID: key, BindingDigest: hash(in.Binding.Value())})
	if err != nil {
		return out, invalid()
	}
	raw, err := s.open("request:"+id+":"+in.State.Value(), pending.Payload)
	var flow challenge
	if err != nil || json.Unmarshal(raw, &flow) != nil || flow.Purpose != p {
		return out, invalid()
	}
	row, err := q.GetPluginSource(ctx, db.GetPluginSourceParams{ID: key})
	if err != nil || row.Revision != pending.Revision || row.Status != "enabled" || callback(row) != in.RedirectURI {
		return out, invalid()
	}
	m, err := release(ctx, q, row)
	if err != nil || in.Issuer != "" && in.Issuer != m.Issuer {
		return out, invalid()
	}
	credential, err := s.open("client:"+id, row.EncryptedSecret)
	if err != nil {
		return out, err
	}
	exchange := s.exchange
	if exchange == nil {
		exchange = plugin.Manifest.Exchange
	}
	identity, err := exchange(m, ctx, row.ClientID, string(credential), callback(row), in.Code.Value(), flow.Nonce.Value(), flow.Verifier.Value())
	if err != nil || !pending.ExpiresAt.Time.After(time.Now()) {
		return out, invalid()
	}
	out = account.ExternalLogin{SourceID: id, Version: row.Revision, Subject: identity.Subject, Name: identity.Name, InvitationToken: flow.Invitation.Value(), AllowRegistration: flow.AllowRegistration}
	out.RequireVerifiedEmail = flow.RequireVerifiedEmail
	if row.TrustEmail && identity.EmailVerified {
		out.Email, out.EmailVerified = identity.Email, true
	}
	return out, nil
}
