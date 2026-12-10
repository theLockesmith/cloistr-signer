package config

import "testing"

func TestDistributedFrost_OffUnlessSwitchedOn(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "true": true, "1": true} {
		t.Setenv("DISTRIBUTED_FROST_ENABLED", value)
		cfg, err := Load()
		if err != nil || cfg.DistributedFrost != want {
			t.Errorf("%q: %+v, %v; want %v", value, cfg != nil && cfg.DistributedFrost, err, want)
		}
	}
	t.Setenv("DISTRIBUTED_FROST_ENABLED", "maybe")
	if _, err := Load(); err == nil {
		t.Error("an unreadable value was accepted")
	}
}
