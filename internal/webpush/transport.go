package webpush

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"time"
)

// Only subscription paths, with no escapes, user info, redirects or query strings.
var provider = regexp.MustCompile(`^https://(fcm\.googleapis\.com/(fcm/send|wp)/|web\.push\.apple\.com/|updates\.push\.services\.mozilla\.com/wpush/v[12]/)[A-Za-z0-9_:-]+={0,2}$`)

// endpointOK also bounds what can go in the private file.
func endpointOK(endpoint string) bool { return len(endpoint) <= 2048 && provider.MatchString(endpoint) }

// Global unicast also includes special-purpose networks. Restrict IPv6 to
// allocated global space, excluding translation, transition and documentation.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

// publicIP rejects local, special and non-routable destinations at dial time.
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// providerDial pins the checked answer while TLS still verifies the provider name.
func providerDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, ErrInvalid
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return nil, ErrInvalid
		}
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	for _, ip := range ips {
		c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
	}
	return nil, errors.New("push provider unavailable")
}

// providerClient has no proxy, cookie jar, redirect or shared connection pool.
func providerClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: providerDial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
