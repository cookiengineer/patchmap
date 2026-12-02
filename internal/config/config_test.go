package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultUsesEnvironment(t *testing.T) {
	t.Setenv("GOPROXY", "https://example.test/proxy,direct")
	t.Setenv("PATCHMAP_OSV_URL", "https://example.test/osv/")
	t.Setenv("PATCHMAP_CONCURRENCY", "7")

	cfg := Default()
	if cfg.GoProxy != "https://example.test/proxy,direct" {
		t.Fatalf("unexpected GOPROXY: %s", cfg.GoProxy)
	}
	if cfg.OSVURL != "https://example.test/osv" {
		t.Fatalf("unexpected OSV URL: %s", cfg.OSVURL)
	}
	if cfg.Concurrency != 7 {
		t.Fatalf("unexpected concurrency: %d", cfg.Concurrency)
	}
	if cfg.Timeout != 2*time.Minute {
		t.Fatalf("unexpected timeout: %s", cfg.Timeout)
	}
	if cfg.CacheDir == "" || filepath.Base(cfg.CacheDir) != "patchmap" {
		t.Fatalf("unexpected cache dir: %s", cfg.CacheDir)
	}
}

func TestOverrides(t *testing.T) {
	cfg := Default().WithCacheDir("/tmp/custom").WithOffline(true)
	if cfg.CacheDir != "/tmp/custom" || !cfg.Offline {
		t.Fatalf("unexpected override: %#v", cfg)
	}
}
