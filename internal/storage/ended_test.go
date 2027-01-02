package storage

import (
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
)

// When a person's sign-ins ended: after signing out everywhere, after the deletion of
// the account, and when somebody has an account for the same key again.
func TestSessionsEnded(t *testing.T) {
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, mk := range testBackends() {
		t.Run(name, func(t *testing.T) {
			s, ctx := mk(t), t.Context()
			if h, ok := s.(SecretHolder); ok {
				h.SetEncryptor(enc)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			pk, threshold, unknown := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
			account := func(id string) {
				t.Helper()
				must(s.CreateUser(ctx, &User{ID: id, Username: id, PasswordHash: "x", Role: "user", CreatedAt: time.Now(), UpdatedAt: time.Now()}))
				must(s.CreateKey(ctx, &Key{ID: id + "k", Name: id + "k", Pubkey: pk, OwnerID: id, EncryptedNsec: "x", CreatedAt: time.Now()}))
			}
			want := func(when, pubkey string, ended, deleted bool) time.Time {
				t.Helper()
				at, gone, err := s.SessionsEnded(ctx, pubkey)
				must(err)
				if !at.IsZero() != ended || !gone.IsZero() != deleted || deleted && !gone.Equal(at) {
					t.Errorf("%s: ended %v, deleted %v; want %v, %v", when, at, gone, ended, deleted)
				}
				if ended && time.Since(at).Abs() > time.Minute {
					t.Errorf("%s: ended at %v", when, at)
				}
				return at
			}

			want("nobody has the key", pk, false, false)
			account("u1")
			must(s.CreateFrostKey(ctx, &FrostKey{ID: "f", Name: "f", Pubkey: threshold, OwnerID: "u1", Threshold: 2, TotalShares: 2, GroupPublicKey: []byte{1}, VerificationShares: []byte{1}, CreatedAt: time.Now()}))
			want("a new account", pk, false, false)
			must(s.RecordSignOut(ctx, "u1"))
			want("the last sign-in is merely gone", pk, false, false)
			must(s.RecordSessionsEnded(ctx, "u1"))
			first := want("signed out everywhere", pk, true, false)
			want("the threshold key too", threshold, true, false)

			must(s.CheckDeleteUser(ctx, "u1")) // only asks whether it would work
			want("asked about a deletion", pk, true, false)
			time.Sleep(5 * time.Millisecond)
			must(s.DeleteUser(ctx, "u1"))
			if second := want("deleted", pk, true, true); !second.After(first) {
				t.Errorf("the deletion is not after the sign-out: %v, %v", second, first)
			}
			want("the threshold key, deleted", threshold, true, true)
			want("another key", unknown, false, false)

			account("u2")
			want("an account for the key again", pk, true, false)

			// The record goes by itself, no day later and no day earlier.
			n, err := s.ForgetEndedAccounts(ctx, time.Now().Add(EndedAccountKept-time.Hour))
			if must(err); n != 0 {
				t.Errorf("%d records went too early", n)
			}
			want2or4 := 4 // two keys, and the derived key of each of two accounts
			if name == "sqlite" {
				want2or4 = 2
			}
			n, err = s.ForgetEndedAccounts(ctx, time.Now().Add(EndedAccountKept+time.Hour))
			if must(err); n != want2or4 {
				t.Errorf("%d records went, want %d", n, want2or4)
			}
			want("afterwards", threshold, false, false)
		})
	}
}

// Somebody without a signing key is known to the apps by the key derived for the account.
func TestSessionsEnded_AccountWithoutAKey(t *testing.T) {
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, mk := range testBackends() {
		if name == "sqlite" {
			continue // it does not store the derived key
		}
		t.Run(name, func(t *testing.T) {
			s, ctx := mk(t), t.Context()
			if h, ok := s.(SecretHolder); ok {
				h.SetEncryptor(enc)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			want := func(when, pubkey string, ended, deleted bool) {
				t.Helper()
				at, gone, err := s.SessionsEnded(ctx, pubkey)
				must(err)
				if !at.IsZero() != ended || !gone.IsZero() != deleted {
					t.Errorf("%s: ended %v, deleted %v; want %v, %v", when, at, gone, ended, deleted)
				}
			}
			other := strings.Repeat("d", 64)
			derived, err := s.DeriveUserPubkey(ctx, "nokey")
			must(err)
			must(s.CreateUser(ctx, &User{ID: "nokey", Username: "nokey", Pubkey: derived, PasswordHash: "x", Role: "user", CreatedAt: time.Now(), UpdatedAt: time.Now()}))
			must(s.CreateUser(ctx, &User{ID: "row", Username: "row", Pubkey: other, PasswordHash: "x", Role: "user", CreatedAt: time.Now(), UpdatedAt: time.Now()}))

			want("before", derived, false, false)
			must(s.RecordSessionsEnded(ctx, "nokey"))
			want("signed out everywhere", derived, true, false)
			must(s.DeleteUser(ctx, "nokey"))
			want("deleted", derived, true, true)

			// A key in the account's row that was not derived for it says nothing.
			must(s.RecordSessionsEnded(ctx, "row"))
			want("a key that is only written in the row, signed out", other, false, false)
			must(s.DeleteUser(ctx, "row"))
			want("a key that is only written in the row, deleted", other, false, false)

			_ = s.DeleteUser(ctx, "never-was")
			ghost, err := s.DeriveUserPubkey(ctx, "never-was")
			must(err)
			want("an account that never was", ghost, false, false)
		})
	}
}

// What stays of a deleted account names nobody.
func TestEndedAccount_StoresNoKey(t *testing.T) {
	enc, _ := crypto.NewEncryptor(strings.Repeat("ab", 32))
	other, _ := crypto.NewEncryptor(strings.Repeat("cd", 32))
	pk := strings.Repeat("a", 64)
	if h := endedHash(enc, pk); strings.Contains(h, pk[:8]) || h == endedHash(other, pk) || h == endedHash(nil, pk) || h != endedHash(enc, pk) {
		t.Errorf("hash %s", h)
	}
}
