package frost

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/bytemare/ecc"
	"github.com/nbd-wtf/go-nostr"

	internalNostr "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
)

// dkgPeer plays the other party of a 2-of-2 key generation by hand.
type dkgPeer struct {
	t          *testing.T
	d          *DistributedDKG
	pubkey     string
	index      int
	polynomial []*ecc.Scalar
	commitment []*ecc.Element
}

func (p *dkgPeer) send(msgType string, payload any) {
	p.t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		p.t.Fatal(err)
	}
	p.d.handleDM(p.pubkey, &internalNostr.DMMessage{Type: msgType, Payload: b})
}

// takePart sends everything the other party of a session sends.
func (p *dkgPeer) takePart(sessionID string) {
	p.t.Helper()
	group := DefaultCiphersuite.Group()
	for range 2 {
		a := group.NewScalar().Random()
		p.polynomial = append(p.polynomial, a)
		p.commitment = append(p.commitment, group.Base().Multiply(a))
	}
	to := 3 - p.index
	share := evaluatePolynomial(p.polynomial, to, group)
	p.send(MsgTypeDKGAccept, DKGAcceptPayload{SessionID: sessionID, Index: p.index})
	p.send(MsgTypeDKGCommit, DKGCommitPayload{SessionID: sessionID, Index: p.index, Commitment: hex.EncodeToString(encodeCommitmentList(p.commitment))})
	p.send(MsgTypeDKGShare, DKGSharePayload{SessionID: sessionID, FromIndex: p.index, ToIndex: to, Share: hex.EncodeToString(share.Encode())})
}

func newDKGWithPeer(t *testing.T, peerIndex int) (*DistributedDKG, *dkgPeer, *mockNostrClientDKG, FrostStorage) {
	t.Helper()
	store, client := newTestStorage(), newMockNostrClientDKG()
	d, err := NewDistributedDKG(store, &testEncryptor{}, nil, nostr.GeneratePrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	d.nostrClient = client
	pk, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	return d, &dkgPeer{t: t, d: d, pubkey: pk, index: peerIndex}, client, store
}

func TestDKG_InvitationFromOutsideDoesNothing(t *testing.T) {
	d, peer, client, store := newDKGWithPeer(t, 1)
	for _, n := range []int{2, -1, 0, 1 << 40} {
		peer.send(MsgTypeDKGInit, DKGInitPayload{
			SessionID: "invited-session", Participants: []string{peer.pubkey, d.pubkey}, Threshold: n, TotalShares: 2,
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
		})
		peer.takePart("invited-session")
		peer.send(MsgTypeDKGComplete, DKGCompletePayload{SessionID: "invited-session", Index: 1, GroupPubkey: "ab"})
	}

	keys, err := store.ListFrostKeys(context.Background())
	if err != nil || len(keys) != 0 || len(d.ListSessions()) != 0 || len(client.sentMessages) != 0 {
		t.Errorf("stored %d keys (%v), opened %d sessions, sent %d messages; want none", len(keys), err, len(d.ListSessions()), len(client.sentMessages))
	}
}

func TestDKG_StartRefusesUnusableNumbers(t *testing.T) {
	d, peer, _, _ := newDKGWithPeer(t, 2)
	many := make([]string, 256)
	for i := range many {
		many[i] = d.pubkey
	}
	for _, c := range []struct {
		participants []string
		threshold    int
	}{{[]string{d.pubkey, peer.pubkey}, -1}, {[]string{d.pubkey, peer.pubkey}, 0}, {[]string{d.pubkey, peer.pubkey}, 1 << 40}, {many, 2}} {
		if _, err := d.InitiateSession(context.Background(), c.participants, c.threshold, "x"); err == nil {
			t.Errorf("accepted threshold %d of %d", c.threshold, len(c.participants))
		}
	}
}

func TestDKG_StartedHereCompletes(t *testing.T) {
	// Contributions are summed in map order, so repeat.
	for range 20 {
		d, peer, _, store := newDKGWithPeer(t, 2)
		ctx, group := context.Background(), DefaultCiphersuite.Group()
		session, err := d.InitiateSession(ctx, []string{d.pubkey, peer.pubkey}, 2, "shared")
		if err != nil {
			t.Fatal(err)
		}
		peer.takePart(session.ID)

		if got := d.GetSession(session.ID); got.Status != DKGStatusComplete {
			t.Fatalf("status %q, want complete", got.Status)
		}
		key, err := store.GetFrostKey(ctx, session.FrostKeyID)
		if err != nil {
			t.Fatal(err)
		}
		if shares, err := store.ListLocalFrostShares(ctx, key.ID); err != nil || len(shares) != 1 || shares[0].ShareIndex != 1 {
			t.Fatalf("local shares %v, %v; want share 1", shares, err)
		}

		// Together the two shares are the key, and each matches its verification share.
		state := d.sessions[session.ID]
		peerShare := evaluatePolynomial(peer.polynomial, 2, group).Add(evaluatePolynomial(state.Polynomial, 2, group))
		verification, err := decodeVerificationShares(key.VerificationShares, group)
		if err != nil {
			t.Fatal(err)
		}
		for i, share := range []*ecc.Scalar{state.MyShare, peerShare} {
			if !verification[i].Equal(group.Base().Multiply(share)) {
				t.Fatalf("verification share %d does not match its share", i+1)
			}
		}
		secret := lagrangeInterpolateAtZero([]int{1, 2}, []*ecc.Scalar{state.MyShare.Copy(), peerShare.Copy()}, group)
		if got := pubkeyToHex(group.Base().Multiply(secret).Encode()); got != key.Pubkey {
			t.Fatalf("the shares make %s, stored key is %s", got, key.Pubkey)
		}
	}
}

// Only a participant may end a session or report its result.
func TestDKG_AbortAndCompleteFromParticipantsOnly(t *testing.T) {
	d, peer, _, _ := newDKGWithPeer(t, 2)
	session, err := d.InitiateSession(context.Background(), []string{d.pubkey, peer.pubkey}, 2, "shared")
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	d.SetCallbacks(nil, func(string, string) { failed++ })
	stranger := &dkgPeer{t: t, d: d, pubkey: "stranger"}

	stranger.send(MsgTypeDKGAbort, DKGAbortPayload{SessionID: session.ID, Reason: "no"})
	if session.Status == DKGStatusAborted || failed != 0 {
		t.Fatal("a stranger ended the session")
	}
	session.GroupPubkey = "ab"
	for _, p := range []*dkgPeer{stranger, peer} {
		p.send(MsgTypeDKGComplete, DKGCompletePayload{SessionID: session.ID, Index: 2, GroupPubkey: "cd"})
	}
	peer.send(MsgTypeDKGAbort, DKGAbortPayload{SessionID: session.ID, Reason: "yes"})
	if session.Status != DKGStatusAborted || failed != 1 {
		t.Error("a participant could not end the session")
	}
}
