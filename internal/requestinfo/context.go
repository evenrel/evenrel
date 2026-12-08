package requestinfo

import (
	"context"
	"net"
)

type Info struct {
	ID          string
	Plane       string
	IP          net.IP // Socket peer. Used by credential source-address policies.
	ForwardedIP net.IP // Client address resolved through configured proxy peers.
}
type key struct{}

func With(ctx context.Context, value Info) context.Context {
	return context.WithValue(ctx, key{}, value)
}
func Get(ctx context.Context) Info { value, _ := ctx.Value(key{}).(Info); return value }

func ClientIP(ctx context.Context) net.IP {
	info := Get(ctx)
	if info.ForwardedIP != nil {
		return info.ForwardedIP
	}
	return info.IP
}
