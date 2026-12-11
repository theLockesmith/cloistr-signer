package nostr

import (
	"context"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
)

// relayConnect connects to a relay the address policy allows.
func relayConnect(ctx context.Context, url string) (*nostr.Relay, error) {
	if err := relayaddr.Allowed(url); err != nil {
		return nil, err
	}
	return nostr.RelayConnect(ctx, url, relayaddr.RelayOptions(url)...)
}
