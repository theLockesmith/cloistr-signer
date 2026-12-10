package safe

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr/nip04"
	"github.com/nbd-wtf/go-nostr/nip44"
)

func TestDecrypt(t *testing.T) {
	key := [32]byte{1, 2, 3}
	var valid44 string
	for _, text := range []string{"x", "exactly 16 bytes", strings.Repeat("long ", 200)} {
		c04, err := nip04.Encrypt(text, key[:])
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecryptNIP04(c04, key[:]); err != nil || got != text {
			t.Errorf("NIP-04 %.10q = %.10q, %v", text, got, err)
		}
		if valid44, err = nip44.Encrypt(text, key); err != nil {
			t.Fatal(err)
		}
		if got, err := DecryptNIP44(valid44, key); err != nil || got != text {
			t.Errorf("NIP-44 %.10q = %.10q, %v", text, got, err)
		}
	}
	block := "AAAAAAAAAAAAAAAAAAAAAA==" // 16 bytes
	for _, content := range []string{
		"", "?iv=", "hello", block, block + "?iv=", block + "?iv=AAAA", "AAAA?iv=" + block, "?iv=" + block,
		block + "?iv=" + block + "?iv=" + block, "!!?iv=" + block,
		strings.Repeat("\n", 132), strings.Repeat("\r\n", 100), strings.Repeat("A", 200), "AgAA" + strings.Repeat("\n", 200),
		valid44[:100] + "\n" + valid44[100:],
	} {
		if _, err := DecryptNIP04(content, key[:]); err == nil {
			t.Errorf("NIP-04 accepted %.30q", content)
		}
		if _, err := DecryptNIP44(content, key); err == nil {
			t.Errorf("NIP-44 accepted %.30q", content)
		}
	}
}

func panicWith(key [32]byte, secret string) { panic(secret + string(key[:])) }

func TestRecover_GoesOnAndLogsNoContent(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)

	after := false
	Do("the test", func() { panicWith([32]byte(bytes.Repeat([]byte{0xab}, 32)), "hunter2") })
	Do("the test", func() { _ = []int{}[len(log.String())] })
	Do("the test", func() { after = true })
	if !after {
		t.Error("did not go on after a panic")
	}
	got := log.String()
	if strings.Contains(got, "hunter2") || strings.Contains(got, "abab") {
		t.Errorf("content was logged: %s", got)
	}
	if !strings.Contains(got, "panicWith") || !strings.Contains(got, "index out of range") {
		t.Errorf("the log does not say where or what: %s", got)
	}
}
