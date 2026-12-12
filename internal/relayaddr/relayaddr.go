// Package relayaddr decides which relay addresses the signer may connect to.
//
// A relay chosen by a user must be wss:// and name a public host. Our own
// configured relays are the only exception, matched exactly. Whether a connection
// goes through the egress proxy is decided by the text of the address (NO_PROXY),
// so the address is checked as text first; Check is enough on its own while the
// proxy is in use. Control adds a check on the IP actually dialled, for direct
// connections.
package relayaddr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// ErrNotAllowed is wrapped by every refusal.
var ErrNotAllowed = errors.New("relay address not allowed")

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotAllowed, fmt.Sprintf(format, args...))
}

// Policy holds the exceptions and the hosts that bypass the egress proxy.
type Policy struct {
	configured map[string]bool // normalised URLs of our own relays
	bypass     []string        // NO_PROXY host and suffix entries, lowercased
}

// NewPolicy builds a policy. configured are our own relay URLs (RELAYS and both
// sides of RELAY_PUBLIC_MAPPINGS); noProxy is the NO_PROXY value.
func NewPolicy(configured []string, noProxy string) *Policy {
	p := &Policy{configured: map[string]bool{}}
	for _, u := range configured {
		if n, ok := normalise(u); ok {
			p.configured[n] = true
		}
	}
	for _, entry := range strings.Split(noProxy, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" || entry == "*" {
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err == nil {
			continue // address ranges are covered by the IP rules
		}
		if _, err := netip.ParseAddr(entry); err == nil {
			continue
		}
		if h, _, err := net.SplitHostPort(entry); err == nil {
			entry = h
		}
		p.bypass = append(p.bypass, entry)
	}
	return p
}

func normalise(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", false
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + path, true
}

// Check reports whether the signer may connect to raw. It needs no DNS.
func (p *Policy) Check(raw string) error {
	if n, ok := normalise(raw); ok && p.configured[n] {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return refuse("not a URL")
	}
	if !strings.EqualFold(u.Scheme, "wss") {
		return refuse("only wss:// relays are allowed")
	}
	if u.User != nil {
		return refuse("a relay address may not contain a user name")
	}
	if u.Port() != "" {
		if _, err := netip.ParseAddrPort("0.0.0.0:" + u.Port()); err != nil {
			return refuse("invalid port")
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return refuse("no host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !IsPublic(ip) {
			return refuse("not a public address")
		}
		return nil
	}
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	switch {
	case len(labels) < 2:
		return refuse("not a public host name")
	case strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x"):
		return refuse("not a public host name") // a number written as a name
	}
	for _, suffix := range []string{"localhost", "local", "internal", "svc", "cluster.local", "home.arpa", "lan", "intranet", "corp"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return refuse("not a public host name")
		}
	}
	for _, entry := range p.bypass {
		bare := strings.TrimPrefix(entry, ".")
		if host == bare || strings.HasSuffix(host, "."+bare) {
			return refuse("this host is reserved")
		}
	}
	return nil
}

var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsPublic reports whether ip is a public unicast address. An IPv4 address carried
// inside IPv6 is judged as that IPv4 address.
func IsPublic(ip netip.Addr) bool {
	ip = ip.WithZone("")
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Control refuses a connection to any address that is not public. Use it as
// net.Dialer.Control: it sees the IP actually dialled, after DNS.
func (p *Policy) Control(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !IsPublic(ap.Addr()) {
		return refuse("not a public address")
	}
	return nil
}

// Transport returns an HTTP transport for user-chosen relays. It keeps the egress
// proxy from the environment; every other connection may reach public addresses
// only. Ready for a go-nostr option that accepts an HTTP client.
func (p *Policy) Transport() *http.Transport {
	guarded := &net.Dialer{Timeout: 10 * time.Second, Control: p.Control}
	direct := &net.Dialer{Timeout: 10 * time.Second}
	proxyFor := http.ProxyFromEnvironment
	return &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			if err := p.Check("wss://" + r.URL.Host); err != nil {
				return nil, err
			}
			return proxyFor(r)
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if proxy, _ := proxyFor(&http.Request{URL: &url.URL{Scheme: "https", Host: "relay.example"}}); proxy != nil && addr == proxy.Host {
				return direct.DialContext(ctx, network, addr) // the egress proxy itself
			}
			return guarded.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:   false,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

var current atomic.Pointer[Policy]

// Use installs the policy every relay connection is checked against. Until it is
// called nothing is checked; the signer installs it at startup.
func Use(p *Policy) {
	current.Store(p)
	if p == nil {
		guardedClient.Store(nil)
		return
	}
	guardedClient.Store(&http.Client{Transport: p.Transport(), CheckRedirect: CheckRedirect})
}

// Allowed checks raw against the installed policy.
func Allowed(raw string) error {
	if p := current.Load(); p != nil {
		return p.Check(raw)
	}
	return nil
}

// Installed reports whether a policy has been installed.
func Installed() bool { return current.Load() != nil }

// IsConfigured reports whether raw is one of our own relays, exactly as configured.
func (p *Policy) IsConfigured(raw string) bool {
	n, ok := normalise(raw)
	return ok && p.configured[n]
}

var guardedClient atomic.Pointer[http.Client]

// HTTPClient returns the client for connections the installed policy checks: it
// dials public addresses only (the egress proxy excepted) and checks redirects.
// Without an installed policy it returns http.DefaultClient.
func HTTPClient() *http.Client {
	if c := guardedClient.Load(); c != nil {
		return c
	}
	return http.DefaultClient
}

// RelayOptions returns the options for connecting to raw: our own configured
// relays are dialled as they are (they live at in-cluster addresses), every other
// relay through HTTPClient.
func RelayOptions(raw string) []nostr.RelayOption {
	p := current.Load()
	if p == nil || p.IsConfigured(raw) {
		return nil
	}
	return []nostr.RelayOption{nostr.WithHTTPClient(HTTPClient())}
}
