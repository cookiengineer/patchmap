// Package nuget implements NuGet ecosystem SBOM and vulnerability support.
package nuget

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// Options configures NuGet support.
type Options struct {
	CacheDir         string
	Offline          bool
	Timeout          time.Duration
	MaxDownloadBytes int64
}

// Support implements the capabilities available for NuGet. Source extraction
// and API diffing are not implemented because .nupkg archives normally contain
// compiled assemblies rather than source.
type Support struct {
	fetcher  *sbom.Fetcher
	manifest *ManifestGenerator
}

// New creates NuGet support.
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
	return &Support{
		fetcher:  sbom.NewFetcher(store, opts.Offline, opts.MaxDownloadBytes),
		manifest: NewManifest(),
	}, nil
}

// Name implements support.EcosystemSupport.
func (s *Support) Name() model.Ecosystem { return model.EcosystemNuGet }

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

// FetchSource implements support.SourceFetcher.
func (s *Support) FetchSource(context.Context, model.Release) (*model.Source, error) {
	return nil, support.ErrUnsupported
}

// ExtractSymbols implements support.SymbolExtractor.
func (s *Support) ExtractSymbols(context.Context, *model.Source, support.SnapshotOptions) (*model.Snapshot, error) {
	return nil, support.ErrUnsupported
}

// AnalyzeUsage implements support.UsageAnalyzer.
func (s *Support) AnalyzeUsage(context.Context, *model.Repository, support.UsageOptions) (*model.UsageIndex, error) {
	return nil, support.ErrUnsupported
}

var _ support.EcosystemSupport = (*Support)(nil)
