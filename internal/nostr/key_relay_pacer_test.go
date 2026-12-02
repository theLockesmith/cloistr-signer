package nostr

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Dials for a response (urgent) go ahead of queued warm-up dials.
func TestDialPacer_UrgentGoesFirst(t *testing.T) {
	p := newDialPacer(10, 1, 0) // one token, then one every 100ms
	ctx := context.Background()
	if err := p.wait(ctx, "h", false); err != nil { // spend the burst
		t.Fatal(err)
	}

	var order []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = p.wait(ctx, "h", false)
			mu.Lock()
			order = append(order, fmt.Sprintf("bg%d", i))
			mu.Unlock()
		}(i)
	}
	time.Sleep(10 * time.Millisecond)
	start := time.Now()
	if err := p.wait(ctx, "h", true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	order = append(order, "urgent")
	mu.Unlock()
	if took := time.Since(start); took > 150*time.Millisecond {
		t.Errorf("urgent wait took %v, want the next token (~100ms)", took)
	}
	wg.Wait()
	if order[0] != "urgent" {
		t.Errorf("first through = %s, want urgent (order %v)", order[0], order)
	}
}

// Pacing is per relay host: a busy relay does not slow dials to another one.
func TestDialPacer_PerHost(t *testing.T) {
	p := newDialPacer(1, 1, 0)
	ctx := context.Background()
	_ = p.wait(ctx, "a", false)
	start := time.Now()
	if err := p.wait(ctx, "b", false); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 50*time.Millisecond {
		t.Errorf("dial to host b waited %v behind host a", took)
	}
}
