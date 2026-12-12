package signer

import (
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

// A request padded with many empty tags is refused on arrival, though its
// values add up to almost nothing; a normal request is still taken in.
func TestHandleEvent_ManyEmptyTagsRefused(t *testing.T) {
	s, _, _, pk := newKeyedSigner(t)

	normal := sizedRequest(t, pk, strings.Repeat("A", 200), nil)
	s.handleEventWithRelay(normal, "")
	if !seen(s, normal.ID) {
		t.Fatal("a normal request (one p tag) was dropped")
	}
	atLimit := make(nostr.Tags, maxRequestTags-1) // plus the p tag
	for i := range atLimit {
		atLimit[i] = nostr.Tag{"t", "x"}
	}
	full := sizedRequest(t, pk, "x", atLimit)
	s.handleEventWithRelay(full, "")
	if !seen(s, full.ID) {
		t.Fatalf("a request with %d tags was dropped", maxRequestTags)
	}

	for name, n := range map[string]int{"one over the limit": maxRequestTags, "300,000": 300_000} {
		t.Run(name, func(t *testing.T) {
			tags := make(nostr.Tags, n)
			for i := range tags {
				tags[i] = nostr.Tag{""}
			}
			ev := sizedRequest(t, pk, "x", tags)
			s.handleEventWithRelay(ev, "")
			if seen(s, ev.ID) {
				t.Fatalf("a request with %d extra empty tags was taken in", n)
			}
		})
	}
}

// requestSize counts each tag and value, not only the value bytes, so empty
// tags still cost what they cost on the wire.
func TestRequestSize_CountsTagOverhead(t *testing.T) {
	bare := &nostr.Event{Content: "x"}
	tagged := &nostr.Event{Content: "x", Tags: nostr.Tags{{""}, {""}, {""}}}
	if requestSize(tagged) <= requestSize(bare)+3*3 {
		t.Fatalf("three empty tags measure %d bytes over none, want more than 9 (brackets, quotes, commas)",
			requestSize(tagged)-requestSize(bare))
	}
}
