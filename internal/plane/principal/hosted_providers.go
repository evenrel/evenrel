package principal

import (
	"context"
	"crypto/sha256"
	"encoding/base64"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/pluginhost"
	"github.com/evenrel/evenrel/internal/requestinfo"
	"github.com/evenrel/evenrel/internal/secret"
)

type hostedProviderInput struct {
	OIDCBrowserInput
	Provider string `path:"provider"`
}
type hostedProviderCallback struct {
	OIDCBrowserInput
	Provider  string `path:"provider"`
	UserAgent string `header:"User-Agent" maxLength:"1024"`
	Body      struct {
		State  secret.String `json:"state" minLength:"43" maxLength:"43"`
		Code   secret.String `json:"code" minLength:"1" maxLength:"4096"`
		Issuer string        `json:"iss,omitempty" maxLength:"1024"`
	}
}

func (a *API) hostedProvider(ctx context.Context, in OIDCBrowserInput, provider string) (oidcBrowserState, pluginhost.Start, error) {
	interaction, err := a.oidcBrowserInteraction(ctx, in, true)
	if err != nil {
		return oidcBrowserState{}, pluginhost.Start{}, err
	}
	state := oidcInteractionState(interaction)
	if state.RequiresAuthTime {
		return state, pluginhost.Start{}, apierr.New("login_required", "choose a sign-in method that can confirm authentication time")
	}
	if state.NextStep != "identify" {
		return state, pluginhost.Start{}, apierr.New("invalid_request", "authentication has already started")
	}
	binding := sha256.Sum256([]byte("provider:" + in.ID + ":" + in.Cookie))
	start := pluginhost.Start{Binding: secret.New(base64.RawURLEncoding.EncodeToString(binding[:])), RedirectURI: a.HostedOrigin + "/oidc/providers/" + provider + "/callback", AllowRegistration: true}
	return state, start, nil
}
func (a *API) beginHostedProvider(ctx context.Context, in *hostedProviderInput) (*providerStartOutput, error) {
	_, body, err := a.hostedProvider(ctx, in.OIDCBrowserInput, in.Provider)
	if err != nil {
		return nil, err
	}
	return a.beginProvider(ctx, in.Provider, pluginhost.Purpose{Interaction: in.ID}, body)
}
func (a *API) completeHostedProvider(ctx context.Context, in *hostedProviderCallback) (*authorizationDataOutput[oidcBrowserState], error) {
	state, start, err := a.hostedProvider(ctx, in.OIDCBrowserInput, in.Provider)
	if err != nil {
		return nil, err
	}
	login, err := a.Plugins.Complete(ctx, in.Provider, pluginhost.Purpose{Interaction: in.ID}, pluginhost.Callback{
		RedirectURI: start.RedirectURI, Binding: start.Binding, Code: in.Body.Code, State: in.Body.State, Issuer: in.Body.Issuer,
	})
	if err != nil {
		return nil, err
	}
	login.IPString, login.UserAgent = requestinfo.ClientIP(ctx).String(), in.UserAgent
	login.BindBrowser = func(ctx context.Context, q *db.Queries, attemptID, sessionID string) error {
		digest := sha256.Sum256([]byte(in.Cookie))
		changed, err := q.BindOIDCExternalLogin(ctx, db.BindOIDCExternalLoginParams{ID: in.ID, RequestHash: digest[:], AttemptID: attemptID, SessionID: sessionID})
		if err != nil {
			return err
		}
		if changed != 1 {
			return apierr.New("invalid_request", "the authentication interaction expired or changed")
		}
		return nil
	}
	result, err := a.Accounts.AuthenticateExternal(ctx, login)
	if err != nil {
		return nil, err
	}
	if result.NextStep == "totp" {
		state.NextStep = "totp"
	} else if result.Tokens != nil {
		state.NextStep, state.SignedInEmail = "consent", result.User.Email
	} else {
		return nil, apierr.New("invalid_grant", "unexpected authentication result")
	}
	return oidcStateOutput(state), nil
}
