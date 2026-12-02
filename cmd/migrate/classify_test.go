package main

import (
	"strings"
	"testing"
)

func TestClassifyForVaultMigration(t *testing.T) {
	cases := map[string]nsecFormat{
		"":                       nsecEmpty,
		"vault:v1:abc":           nsecVault,
		"pbk:salt:ct":            nsecPassphrase,
		"pbk2:salt:ct":           nsecPassphrase,
		"enc:abc":                nsecLocal,
		strings.Repeat("11", 32): nsecUnprefixed, // legacy plaintext nsec
		"something-else":         nsecUnprefixed,
	}
	for in, want := range cases {
		if got := classifyForVaultMigration(in); got != want {
			t.Errorf("classify(%.12q) = %d, want %d", in, got, want)
		}
	}
}
