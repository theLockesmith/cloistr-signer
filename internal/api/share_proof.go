package api

import (
	"time"

	"github.com/nbd-wtf/go-nostr"
)

const (
	shareProofAction = "frost-share-import"
	shareProofFresh  = 5 * time.Minute
)

// verifyShareProof reports whether ev is a signature by pubkey for the import of a share
// of that key into the account userID: kind 27235, created within the last minutes, with
// tags ["action", "frost-share-import"] and ["user", userID]. Bound to the account, so
// that one person's proof is of no use to another.
func verifyShareProof(ev *nostr.Event, pubkey, userID string, now time.Time) bool {
	if ev == nil || ev.Kind != nostr.KindHTTPAuth || ev.PubKey != pubkey || userID == "" ||
		now.Sub(ev.CreatedAt.Time()).Abs() > shareProofFresh ||
		!hasTag(ev, "action", shareProofAction) || !hasTag(ev, "user", userID) {
		return false
	}
	ok, err := ev.CheckSignature()
	return err == nil && ok
}

func hasTag(ev *nostr.Event, name, value string) bool {
	for _, t := range ev.Tags {
		if len(t) >= 2 && t[0] == name && t[1] == value {
			return true
		}
	}
	return false
}
