package patchmap

import (
	"testing"
	"time"
)

func TestDefaultConfigAndNew(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.CacheDir == "" || cfg.GOOS == "" || cfg.GOARCH == "" {
		t.Fatalf("incomplete default config: %#v", cfg)
	}
	if cfg.Timeout != 2*time.Minute {
		t.Fatalf("unexpected timeout: %s", cfg.Timeout)
	}
	cfg.CacheDir = t.TempDir()
	cfg.Offline = true
	engine, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if engine == nil {
		t.Fatal("nil engine")
	}
}
