package principal

import (
	"context"

	"github.com/danielgtaylor/huma/v2"
	"github.com/evenrel/evenrel/internal/pluginhost"
	"github.com/evenrel/evenrel/internal/requestinfo"
	"github.com/evenrel/evenrel/internal/route"
)

type providersOutput struct {
	Body struct {
		Data pluginhost.Discovery `json:"data"`
	}
}
type providerStartInput struct {
	ID   string `path:"id"`
	Body pluginhost.Start
}
type providerStartOutput struct {
	Body struct {
		Data pluginhost.Authorization `json:"data"`
	}
}
type providerCompleteInput struct {
	ID        string `path:"id"`
	UserAgent string `header:"User-Agent" maxLength:"1024"`
	Body      pluginhost.Callback
}
type linkStartInput struct {
	Authorization string `header:"Authorization"`
	ID            string `path:"id"`
	Body          pluginhost.Start
}
type linkCompleteInput struct {
	Authorization string `header:"Authorization"`
	ID            string `path:"id"`
	Body          pluginhost.Callback
}
type unlinkInput struct {
	Authorization string `header:"Authorization"`
	ID            string `path:"id"`
}
type linkOutput struct {
	Body struct {
		Data struct {
			OK bool `json:"ok"`
		} `json:"data"`
	}
}

func (a *API) registerProviderRoutes(api huma.API) {
	route.Register(api, route.NewSpec("auth.providers.list", "GET", "/v1/auth/providers", route.Principal, "", []route.Subject{route.Public}), a.providers)
	route.Register(api, route.NewSpec("auth.providers.start", "POST", "/v1/auth/providers/{id}/start", route.Principal, "", []route.Subject{route.Public}), a.startProvider)
	route.Register(api, route.NewSpec("auth.providers.complete", "POST", "/v1/auth/providers/{id}/complete", route.Principal, "", []route.Subject{route.Public}), a.completeProvider)
	route.Register(api, route.NewSpec("me.providers.list", "GET", "/v1/me/providers", route.Principal, "", []route.Subject{route.User}), a.myProviders)
	route.Register(api, route.NewSpec("me.providers.link", "POST", "/v1/me/providers/{id}/link/start", route.Principal, "", []route.Subject{route.User}, route.WithStepUp()), a.startLink)
	route.Register(api, route.NewSpec("me.providers.link.complete", "POST", "/v1/me/providers/{id}/link/complete", route.Principal, "", []route.Subject{route.User}), a.completeLink)
	route.Register(api, route.NewSpec("me.providers.unlink", "DELETE", "/v1/me/providers/{id}", route.Principal, "", []route.Subject{route.User}, route.WithStepUp()), a.unlink)
}

type discoveryInput struct {
	Base string `query:"callback_base" maxLength:"1900"`
}
type myDiscoveryInput struct {
	Authorization string `header:"Authorization"`
	Base          string `query:"callback_base" maxLength:"1900"`
}

func (a *API) providers(ctx context.Context, in *discoveryInput) (*providersOutput, error) {
	return a.discoverProviders(ctx, "", in.Base)
}
func (a *API) myProviders(ctx context.Context, in *myDiscoveryInput) (*providersOutput, error) {
	claims, err := a.userClaims(ctx, in.Authorization)
	if err != nil {
		return nil, err
	}
	return a.discoverProviders(ctx, claims.Subject, in.Base)
}
func (a *API) discoverProviders(ctx context.Context, user, base string) (*providersOutput, error) {
	data, err := a.Plugins.Discover(ctx, user, base)
	if err != nil {
		return nil, err
	}
	out := &providersOutput{}
	out.Body.Data = data
	return out, nil
}
func (a *API) startProvider(ctx context.Context, in *providerStartInput) (*providerStartOutput, error) {
	return a.beginProvider(ctx, in.ID, pluginhost.Purpose{}, in.Body)
}
func (a *API) beginProvider(ctx context.Context, id string, purpose pluginhost.Purpose, body pluginhost.Start) (*providerStartOutput, error) {
	data, err := a.Plugins.BeginAuthentication(ctx, id, purpose, body)
	if err != nil {
		return nil, err
	}
	out := &providerStartOutput{}
	out.Body.Data = data
	return out, nil
}
func (a *API) completeProvider(ctx context.Context, in *providerCompleteInput) (*AuthOutput, error) {
	login, err := a.Plugins.Complete(ctx, in.ID, pluginhost.Purpose{}, in.Body)
	if err != nil {
		return nil, err
	}
	login.IPString, login.UserAgent = requestinfo.ClientIP(ctx).String(), in.UserAgent
	data, err := a.Accounts.AuthenticateExternal(ctx, login)
	if err != nil {
		return nil, err
	}
	out := &AuthOutput{}
	out.Body.Data = data
	return out, nil
}
func (a *API) startLink(ctx context.Context, in *linkStartInput) (*providerStartOutput, error) {
	claims, err := a.userClaims(ctx, in.Authorization)
	if err != nil {
		return nil, err
	}
	ctx, err = a.principalStepUpContext(ctx, in.Authorization, "me.providers.link", map[string]string{"id": in.ID})
	if err != nil {
		return nil, err
	}
	return a.beginProvider(ctx, in.ID, pluginhost.Purpose{User: claims.Subject, Session: claims.SessionID}, pluginhost.Start{RedirectURI: in.Body.RedirectURI, Binding: in.Body.Binding})
}
func (a *API) completeLink(ctx context.Context, in *linkCompleteInput) (*linkOutput, error) {
	claims, err := a.userClaims(ctx, in.Authorization)
	if err != nil {
		return nil, err
	}
	login, err := a.Plugins.Complete(ctx, in.ID, pluginhost.Purpose{User: claims.Subject, Session: claims.SessionID}, in.Body)
	if err != nil {
		return nil, err
	}
	if err := a.Accounts.LinkExternal(ctx, claims.Subject, claims.SessionID, login); err != nil {
		return nil, err
	}
	out := &linkOutput{}
	out.Body.Data.OK = true
	return out, nil
}
func (a *API) unlink(ctx context.Context, in *unlinkInput) (*linkOutput, error) {
	claims, err := a.userClaims(ctx, in.Authorization)
	if err != nil {
		return nil, err
	}
	ctx, err = a.principalStepUpContext(ctx, in.Authorization, "me.providers.unlink", map[string]string{"id": in.ID})
	if err != nil {
		return nil, err
	}
	if err := a.Accounts.UnlinkExternal(ctx, claims.Subject, claims.SessionID, in.ID); err != nil {
		return nil, err
	}
	out := &linkOutput{}
	out.Body.Data.OK = true
	return out, nil
}
