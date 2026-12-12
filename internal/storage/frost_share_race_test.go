package storage

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Two concurrent writes of a share at the same key and index: exactly one
// lands, and the other is told the share exists (not a generic failure, and
// not "not found").
func TestCreateFrostShare_ConcurrentSameIndexOneLands(t *testing.T) {
	backends := map[string]func(t *testing.T) Storage{
		"memory": func(t *testing.T) Storage { return NewMemoryStorage() },
		"sqlite": func(t *testing.T) Storage {
			s, err := NewSQLiteStorage(t.TempDir() + "/test.db")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		},
	}
	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			ctx := context.Background()
			key := &FrostKey{ID: "k1", Pubkey: "pk1", Threshold: 2, TotalShares: 3,
				GroupPublicKey: []byte{1}, VerificationShares: []byte{2}, CreatedAt: time.Now()}
			if err := s.CreateFrostKey(ctx, key); err != nil {
				t.Fatal(err)
			}
			for round := 0; round < 20; round++ {
				idx := round + 1
				var wg sync.WaitGroup
				errs := make([]error, 2)
				start := make(chan struct{})
				for i := range errs {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						<-start
						errs[i] = s.CreateFrostShare(ctx, &FrostShare{
							ID:         key.ID + "-" + string(rune('a'+i)) + "-" + time.Now().Format("150405.000000000"),
							FrostKeyID: key.ID, ShareIndex: idx, EncryptedShare: []byte{byte(i)},
							IsLocal: true, CreatedAt: time.Now(),
						})
					}(i)
				}
				close(start)
				wg.Wait()
				landed, exists := 0, 0
				for _, err := range errs {
					switch {
					case err == nil:
						landed++
					case errors.Is(err, ErrFrostShareExists):
						exists++
					default:
						t.Fatalf("round %d: unexpected error %v", round, err)
					}
				}
				if landed != 1 || exists != 1 {
					t.Fatalf("round %d: %d landed, %d told it exists; want 1 and 1", round, landed, exists)
				}
			}
		})
	}
}
