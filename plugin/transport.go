package plugin

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

const (
	maxResponseSize = 256 << 10
	exchangeTimeout = 15 * time.Second
)

var errProvider = errors.New("authentication provider request failed")

// Public routing is narrower than IsGlobalUnicast. In particular, reject
// shared, documentation, metadata, transition and IPv4 translation networks.
var blockedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" ||
		ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, network := range blockedNetworks {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" || !validHost(host) {
		return nil, errProvider
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil || len(ips) == 0 {
		return nil, errProvider
	}
	// Fail closed on mixed answers. Dial a vetted IP directly so DNS cannot
	// change the destination between validation and connect. TLS still uses
	// the original URL host for SNI and certificate verification.
	for _, ip := range ips {
		if !publicIP(ip) {
			return nil, errProvider
		}
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errProvider
}

func providerTransport() *http.Transport {
	return &http.Transport{
		DialContext:            dialPublic,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    5 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
	}
}

// Apply the same restrictions to the token client, JWKS and user lookups.
// No proxy, ambient client, discovery response or redirect can select a URL.
type checkedTransport struct {
	manifest Manifest
	base     http.RoundTripper
}

func (t checkedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	m := t.manifest
	endpoint := req.URL.String()
	isToken := req.Method == http.MethodPost && endpoint == m.TokenEndpoint
	isRead := req.Method == http.MethodGet &&
		(endpoint == m.JWKSURI || endpoint == m.UserEndpoint || endpoint == m.EmailsEndpoint)
	if !slices.Contains(m.AllowedHosts, req.URL.Host) || (!isToken && !isRead) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errProvider
	}
	req = req.Clone(req.Context())
	req.Header.Set("Accept", "application/json")
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, errProvider
	}
	defer func(body io.ReadCloser) { _ = body.Close() }(resp.Body)
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxResponseSize {
		return nil, errProvider
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil || len(data) > maxResponseSize {
		return nil, errProvider
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}
