// Package composer implements Composer/Packagist ecosystem support.
package composer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
	"github.com/cookiengineer/patchmap/pkg/support/lsp"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// Options configures Composer support.
type Options struct {
	CacheDir         string
	Offline          bool
	Timeout          time.Duration
	MaxDownloadBytes int64
}

// Support implements patchmap's Composer ecosystem support.
type Support struct {
	cache    *cache.Store
	fetcher  *sbom.Fetcher
	profile  lsp.Profile
	timeout  time.Duration
	manifest *ManifestGenerator
}

// New creates Composer support.
func New(opts Options) (*Support, error) {
	cacheDir := opts.CacheDir
	if cacheDir == "" {
		userCache, err := os.UserCacheDir()
		if err != nil || userCache == "" {
			cacheDir = filepath.Join(os.TempDir(), "patchmap")
			if err := os.MkdirAll(cacheDir, 0o700); err != nil {
				return nil, err
			}
		} else {
			cacheDir = filepath.Join(userCache, "patchmap")
		}
	}
	store, err := cache.New(cacheDir)
	if err != nil {
		return nil, err
	}
	profile, ok := lsp.ProfileByName("php")
	if !ok {
		return nil, errors.New("composer: php LSP profile is not registered")
	}
	return &Support{
		cache:    store,
		fetcher:  sbom.NewFetcher(store, opts.Offline, opts.MaxDownloadBytes),
		profile:  profile,
		timeout:  opts.Timeout,
		manifest: NewManifest(),
	}, nil
}

// Name implements support.EcosystemSupport.
func (s *Support) Name() model.Ecosystem { return model.EcosystemComposer }

// Detect implements support.Detector.
func (s *Support) Detect(ctx context.Context, dir string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	return s.manifest.Detect(ctx, dir)
}

// GenerateSBOM implements support.SBOMGenerator.
func (s *Support) GenerateSBOM(ctx context.Context, target support.Target) (*model.SBOM, error) {
	dir := target.Dir
	if dir == "" && target.Repository != nil {
		dir = target.Repository.Dir
	}
	result, err := s.manifest.Generate(ctx, dir, sbom.Options{})
	if err != nil {
		return nil, err
	}
	return result.SBOM, nil
}

// ExtractSymbols implements support.SymbolExtractor.
func (s *Support) ExtractSymbols(ctx context.Context, source *model.Source, opts support.SnapshotOptions) (*model.Snapshot, error) {
	return s.provider().ExtractSymbols(ctx, source, opts)
}

// AnalyzeUsage implements support.UsageAnalyzer.
func (s *Support) AnalyzeUsage(ctx context.Context, repo *model.Repository, opts support.UsageOptions) (*model.UsageIndex, error) {
	return s.provider().AnalyzeUsage(ctx, repo, opts)
}

func (s *Support) provider() *lsp.Provider {
	return &lsp.Provider{
		Profile: s.profile,
		Options: lsp.Options{CacheDir: s.cache.Root(), Timeout: s.timeout},
	}
}

var _ support.EcosystemSupport = (*Support)(nil)
