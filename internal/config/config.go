// Package config contains patchmap's runtime defaults and environment handling.
package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Config contains runtime options shared by the CLI and the engine.
type Config struct {
	CacheDir          string
	GoProxy           string
	OSVURL            string
	Timeout           time.Duration
	Concurrency       int
	Offline           bool
	IncludeTests      bool
	IncludePrerelease bool
	SecurityOnly      bool
	GOOS              string
	GOARCH            string
	BuildTags         []string
	MaxDownloadBytes  int64
}

// Default returns conservative defaults for the current environment.
func Default() Config {
	cacheDir, err := os.UserCacheDir()
	if err != nil || cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), "patchmap")
	}

	proxy := os.Getenv("GOPROXY")
	if proxy == "" {
		proxy = "https://proxy.golang.org,direct"
	}

	osvURL := os.Getenv("PATCHMAP_OSV_URL")
	if osvURL == "" {
		osvURL = "https://api.osv.dev"
	}

	concurrency := 4
	if value := os.Getenv("PATCHMAP_CONCURRENCY"); value != "" {
		if parsed, err := strconv.Atoi(value); err == nil && parsed > 0 {
			concurrency = parsed
		}
	}

	return Config{
		CacheDir:         filepath.Join(cacheDir, "patchmap"),
		GoProxy:          proxy,
		OSVURL:           strings.TrimRight(osvURL, "/"),
		Timeout:          2 * time.Minute,
		Concurrency:      concurrency,
		GOOS:             runtime.GOOS,
		GOARCH:           runtime.GOARCH,
		MaxDownloadBytes: 512 << 20,
	}
}

// WithCacheDir overrides the cache directory.
func (c Config) WithCacheDir(dir string) Config {
	if dir != "" {
		c.CacheDir = dir
	}
	return c
}

// WithOffline toggles offline mode.
func (c Config) WithOffline(offline bool) Config {
	c.Offline = offline
	return c
}
