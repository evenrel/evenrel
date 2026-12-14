package ops

import (
	"context"

	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/operator"
	"github.com/evenrel/evenrel/internal/pluginhost"
)

type pluginChangeInput struct {
	Authorization string `header:"Authorization"`
	Body          pluginhost.Change
}
type pluginChangeOutput struct {
	Body struct {
		Data pluginhost.Installation `json:"data"`
	}
}
type pluginListOutput struct {
	Body struct {
		Data []pluginhost.Installation `json:"data"`
	}
}

func (a *API) listPlugins(ctx context.Context, in *AuthInput) (*pluginListOutput, error) {
	token, err := bearer(in.Authorization)
	if err != nil {
		return nil, err
	}
	out := &pluginListOutput{}
	err = a.Operators.Run(ctx, token, "ops.plugins.list", "ops:plugins:authentication", nil, func(q *db.Queries, _ operator.Session) error {
		var e error
		out.Body.Data, e = pluginhost.List(ctx, q)
		return e
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (a *API) changePlugin(ctx context.Context, in *pluginChangeInput) (*pluginChangeOutput, error) {
	token, err := bearer(in.Authorization)
	if err != nil {
		return nil, err
	}
	digest, err := canonicalDigestValue(in.Body)
	if err != nil {
		return nil, err
	}
	out := &pluginChangeOutput{}
	err = a.Operators.Run(ctx, token, "ops.plugins.change", "ops:plugins:authentication", digest, func(q *db.Queries, op operator.Session) error {
		var e error
		out.Body.Data, e = a.Plugins.Apply(ctx, q, op.UserID, in.Body)
		return e
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
