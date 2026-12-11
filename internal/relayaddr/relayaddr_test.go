package relayaddr

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

const noProxy = ".svc.cluster.local,.cluster.local,localhost,127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,cloistr-relay,vault.aegis-hq.xyz,discover.cloistr.xyz"

func prodPolicy() *Policy {
	return NewPolicy([]string{
		"ws://cloistr-relay.cloistr.svc.cluster.local", "wss://relay.cloistr.xyz", "ws://cloistr-relay",
	}, noProxy)
}

func TestCheck(t *testing.T) {
	p := prodPolicy()
	allowed := []string{
		"wss://relay.damus.io", "wss://relay.damus.io/", "WSS://Relay.Example.com:8443/path", "wss://nos.lol.",
		"wss://8.8.8.8", "wss://[2606:4700::1111]:443",
		// our own relays, exactly as configured
		"ws://cloistr-relay.cloistr.svc.cluster.local", "ws://cloistr-relay.cloistr.svc.cluster.local/", "wss://relay.cloistr.xyz", "ws://cloistr-relay",
	}
	for _, u := range allowed {
		if err := p.Check(u); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	refused := []string{
		"", "relay.damus.io", "ws://relay.damus.io", "https://relay.damus.io", "wss://", "wss://user:pw@relay.damus.io", "wss://user@relay.damus.io",
		"wss://relay.damus.io:99999",
		// private, loopback, link-local, shared, reserved, multicast, unspecified
		"wss://10.0.0.1", "wss://172.16.5.4", "wss://192.168.1.1", "wss://127.0.0.1", "wss://127.8.8.8", "wss://169.254.169.254",
		"wss://100.64.0.1", "wss://0.0.0.0", "wss://224.0.0.1", "wss://255.255.255.255", "wss://192.0.2.1", "wss://198.18.0.1", "wss://240.0.0.1",
		"wss://[::1]", "wss://[::]", "wss://[fd00::1]", "wss://[fe80::1]", "wss://[fe80::1%25eth0]", "wss://[ff02::1]", "wss://[2001:db8::1]",
		// IPv4 inside IPv6
		"wss://[::ffff:10.0.0.1]", "wss://[::ffff:127.0.0.1]", "wss://[::ffff:a00:1]", "wss://[::10.0.0.1]",
		"wss://[64:ff9b::a00:1]", "wss://[2002:a00:1::]", "wss://[2001::1]",
		// names that are not public, or that bypass the egress proxy
		"wss://localhost", "wss://LOCALHOST.", "wss://relay", "wss://cloistr-relay", "wss://cloistr-relay:7777",
		"wss://cloistr-relay.cloistr.svc.cluster.local", "wss://x.svc", "wss://printer.local", "wss://db.internal", "wss://a.localhost",
		"wss://vault.aegis-hq.xyz", "wss://vault.aegis-hq.xyz:8200", "wss://VAULT.aegis-hq.xyz.", "wss://sub.vault.aegis-hq.xyz", "wss://discover.cloistr.xyz",
		"wss://2130706433", "wss://0x7f000001", "wss://127.1", "wss://1.2.3.4.5",
		// configured relays match exactly, not by host
		"wss://cloistr-relay.cloistr.svc.cluster.local", "ws://cloistr-relay.cloistr.svc.cluster.local/other", "ws://cloistr-relay:1234",
	}
	for _, u := range refused {
		if err := p.Check(u); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%q allowed (%v)", u, err)
		}
	}
}

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700::1111": true, "::ffff:1.1.1.1": true,
		"10.1.1.1": false, "::ffff:192.168.0.1": false, "100.100.100.100": false, "fc00::1": false, "64:ff9b::808:808": false,
	} {
		if got := IsPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublic(%s) = %v, want %v", s, got, want)
		}
	}
}

// The dial-time check sees the address actually dialled, so a public name that
// resolves to a private address is refused.
func TestTransport_RefusesPrivateDialsAndRedirects(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("NO_PROXY", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	tr := prodPolicy().Transport()
	tr.Proxy = nil // the text check is tested above; here only the dial
	tr.DialContext = func(next func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			// "public.example" resolves to the test server's loopback address
			if strings.HasPrefix(addr, "public.example:") {
				addr = "127.0.0.1:" + port
			}
			return next(ctx, network, addr)
		}
	}(tr.DialContext)
	client := &http.Client{Transport: tr}
	if _, err := client.Get("http://public.example:" + port); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("dial to a loopback address = %v, want a refusal", err)
	}
}

func TestUse(t *testing.T) {
	defer Use(nil)
	Use(nil)
	if Allowed("ws://10.0.0.1") != nil || Installed() {
		t.Error("checked without a policy")
	}
	Use(prodPolicy())
	if !Installed() || Allowed("ws://10.0.0.1") == nil || Allowed("wss://relay.damus.io") != nil {
		t.Error("the installed policy was not used")
	}
}

// Our own relays connect as configured; any other relay gets the guarded client.
func TestRelayOptions(t *testing.T) {
	defer Use(nil)
	Use(nil)
	if RelayOptions("wss://relay.damus.io") != nil || HTTPClient() != http.DefaultClient {
		t.Error("options without a policy")
	}
	Use(prodPolicy())
	if RelayOptions("ws://cloistr-relay") != nil {
		t.Error("our own relay got the guarded client")
	}
	if len(RelayOptions("wss://relay.damus.io")) != 1 || HTTPClient() == http.DefaultClient {
		t.Error("an outside relay did not get the guarded client")
	}
}
