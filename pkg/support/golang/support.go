// Package golang implements patchmap's native Go ecosystem support.
package golang

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/internal/registry/goproxy"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

// Options configures the native Go integration.
type Options struct {
	CacheDir         string
	GoProxy          string
	Offline          bool
	GOOS             string
	GOARCH           string
	MaxDownloadBytes int64
	ReleaseTTL       time.Duration
}

// Support implements Go SBOM generation, releases, source fetching, symbol
// extraction, and usage analysis.
type Support struct {
	cache  *cache.Store
	proxy  *goproxy.Client
	goos   string
	goarch string
}

// New creates a Go support instance with its own cache and proxy client.
func New(opts Options) (*Support, error) {
	cacheDir := opts.CacheDir
	if cacheDir == "" {
		userCache, err := os.UserCacheDir()
		if err != nil || userCache == "" {
			cacheDir = filepath.Join(os.TempDir(), "patchmap")
		} else {
			cacheDir = filepath.Join(userCache, "patchmap")
		}
	}
	store, err := cache.New(cacheDir)
	if err != nil {
		return nil, err
	}

	goProxy := opts.GoProxy
	if goProxy == "" {
		goProxy = os.Getenv("GOPROXY")
		if goProxy == "" {
			goProxy = "https://proxy.golang.org,direct"
		}
	}
	proxyURL, err := goproxy.ParseProxyURL(goProxy)
	if err != nil && !opts.Offline {
		return nil, err
	}
	proxy := goproxy.New(proxyURL, store, opts.Offline)
	if opts.MaxDownloadBytes > 0 {
		proxy.MaxBytes = opts.MaxDownloadBytes
	}
	if opts.ReleaseTTL > 0 {
		proxy.ReleaseTTL = opts.ReleaseTTL
	}

	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return newSupport(store, proxy, goos, goarch), nil
}

func newSupport(store *cache.Store, proxy *goproxy.Client, goos, goarch string) *Support {
	if goos == "" {
		goos = "linux"
	}
	if goarch == "" {
		goarch = "amd64"
	}
	return &Support{cache: store, proxy: proxy, goos: goos, goarch: goarch}
}

// Name implements support.EcosystemSupport.
func (s *Support) Name() model.Ecosystem {
	return model.EcosystemGo
}

// Detect implements support.Detector.
func (s *Support) Detect(_ context.Context, dir string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	info, err := os.Stat(filepath.Join(dir, "go.mod"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return !info.IsDir(), nil
}

var _ support.EcosystemSupport = (*Support)(nil)
