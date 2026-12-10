package frost

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/bytemare/secret-sharing/keys"
)

// CheckedBundle is the decoded content of a ShareBundle that passed Check.
type CheckedBundle struct {
	Pubkey             string // x-only, lowercase hex
	GroupPublicKey     []byte
	VerificationShares []byte
	ShareData          []byte
}

// Check decodes everything a bundle carries and checks that it fits together, so
// that nothing is stored from one that could not be used.
func (b *ShareBundle) Check() (*CheckedBundle, error) {
	if b.Threshold < 1 || b.TotalShares < b.Threshold || b.TotalShares > 0xffff {
		return nil, errors.New("invalid threshold configuration")
	}
	if b.ShareIndex < 1 || b.ShareIndex > b.TotalShares {
		return nil, errors.New("invalid share_index")
	}
	group := DefaultCiphersuite.Group()

	groupKey, err := hex.DecodeString(b.GroupPublicKey)
	if err != nil || len(groupKey) != group.ElementLength() {
		return nil, errors.New("invalid group_public_key: must be a compressed secp256k1 point in hex")
	}
	groupPoint := group.NewElement()
	if err := groupPoint.Decode(groupKey); err != nil || groupPoint.IsIdentity() {
		return nil, errors.New("invalid group_public_key: not a point on the curve")
	}

	verification, err := hex.DecodeString(b.VerificationShares)
	if err != nil {
		return nil, errors.New("invalid verification_shares: must be hex encoded")
	}
	points, err := decodeVerificationShares(verification, group)
	if err != nil || len(points) != b.TotalShares {
		return nil, errors.New("invalid verification_shares: need one point per share")
	}

	shareData, err := hex.DecodeString(b.ShareData)
	if err != nil {
		return nil, errors.New("invalid share_data: must be hex encoded")
	}
	share, err := decodeKeyShare(shareData, group)
	if err != nil || share.Group() != group {
		return nil, errors.New("invalid share_data: not a key share")
	}
	if int(share.Identifier()) != b.ShareIndex || !share.VerificationKey.Equal(groupPoint) ||
		!group.Base().Multiply(share.Secret).Equal(points[b.ShareIndex-1]) {
		return nil, errors.New("invalid share_data: does not belong to this key and index")
	}

	return &CheckedBundle{
		Pubkey:             pubkeyToHex(groupKey),
		GroupPublicKey:     groupKey,
		VerificationShares: verification,
		ShareData:          shareData,
	}, nil
}

// storedPublicKeyShares returns the public key share of every participant of a
// stored key, or an error when the row does not hold one for each.
func storedPublicKeyShares(key *FrostKey) ([]*keys.PublicKeyShare, error) {
	group := DefaultCiphersuite.Group()
	points, err := decodeVerificationShares(key.VerificationShares, group)
	if err != nil {
		return nil, fmt.Errorf("failed to decode verification shares: %w", err)
	}
	if len(points) != key.TotalShares {
		return nil, fmt.Errorf("key has %d verification shares, want %d", len(points), key.TotalShares)
	}
	shares := make([]*keys.PublicKeyShare, len(points))
	for i, point := range points {
		shares[i] = &keys.PublicKeyShare{PublicKey: point, ID: uint16(i + 1), Group: group}
	}
	return shares, nil
}
