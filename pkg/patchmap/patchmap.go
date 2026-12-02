// Package patchmap is the embeddable Go API for patchmap.
//
// The CLI is a thin wrapper around this package. Language integrations are
// exposed through package support and pkg/model.
package patchmap

import (
	"context"
	"time"

	"github.com/cookiengineer/patchmap/internal/app"
	"github.com/cookiengineer/patchmap/internal/config"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// Config contains runtime options shared by the library and CLI.
type Config struct {
	CacheDir         string
	GoProxy          string
	OSVURL           string
	Timeout          time.Duration
	Concurrency      int
	Offline          bool
	GOOS             string
	GOARCH           string
	BuildTags        []string
	MaxDownloadBytes int64
}

// DefaultConfig returns the same conservative defaults used by the CLI.
func DefaultConfig() Config {
	return fromInternal(config.Default())
}

// Engine is a language-neutral analysis engine with native Go support.
type Engine struct {
	inner *app.Engine
}

// ScanOptions controls a scan.
type ScanOptions struct {
	IncludeTests      bool
	IncludePrerelease bool
	SecurityOnly      bool
	Patterns          []string
}

// New creates an engine.
func New(cfg Config) (*Engine, error) {
	engine, err := app.New(toInternal(cfg))
	if err != nil {
		return nil, err
	}
	return &Engine{inner: engine}, nil
}

// GenerateSBOM creates an SBOM for a local repository, auto-detecting the
// ecosystem-specific generator.
func (e *Engine) GenerateSBOM(ctx context.Context, dir string) (*model.SBOM, error) {
	return e.inner.GenerateSBOM(ctx, dir)
}

// GenerateSBOMWith creates an SBOM using a named generator.
func (e *Engine) GenerateSBOMWith(ctx context.Context, dir, generator string) (*sbom.Result, error) {
	return e.inner.GenerateSBOMWith(ctx, dir, generator)
}

// LocateSBOMs finds existing CycloneDX documents in a project tree.
func (e *Engine) LocateSBOMs(ctx context.Context, dir string) ([]sbom.Candidate, error) {
	return e.inner.LocateSBOMs(ctx, dir)
}

// Inspect returns the exported API snapshot for a module release.
func (e *Engine) Inspect(ctx context.Context, modulePath, version string) (*model.Snapshot, error) {
	return e.inner.Inspect(ctx, modulePath, version)
}

// Diff compares two module releases.
func (e *Engine) Diff(ctx context.Context, modulePath, from, to string) (*model.APIDiff, error) {
	return e.inner.Diff(ctx, modulePath, from, to)
}

// Scan analyses an SBOM. If repoDir is non-empty, usage analysis is performed.
func (e *Engine) Scan(ctx context.Context, sbom *model.SBOM, repoDir string, opts ScanOptions) (*model.Report, error) {
	return e.inner.Scan(ctx, sbom, repoDir, app.ScanOptions{
		IncludeTests:      opts.IncludeTests,
		IncludePrerelease: opts.IncludePrerelease,
		SecurityOnly:      opts.SecurityOnly,
		Patterns:          opts.Patterns,
	})
}

func toInternal(cfg Config) config.Config {
	internal := config.Default()
	if cfg.CacheDir != "" {
		internal.CacheDir = cfg.CacheDir
	}
	if cfg.GoProxy != "" {
		internal.GoProxy = cfg.GoProxy
	}
	if cfg.OSVURL != "" {
		internal.OSVURL = cfg.OSVURL
	}
	if cfg.Timeout > 0 {
		internal.Timeout = cfg.Timeout
	}
	if cfg.Concurrency > 0 {
		internal.Concurrency = cfg.Concurrency
	}
	internal.Offline = cfg.Offline
	if cfg.GOOS != "" {
		internal.GOOS = cfg.GOOS
	}
	if cfg.GOARCH != "" {
		internal.GOARCH = cfg.GOARCH
	}
	if len(cfg.BuildTags) > 0 {
		internal.BuildTags = append([]string(nil), cfg.BuildTags...)
	}
	if cfg.MaxDownloadBytes > 0 {
		internal.MaxDownloadBytes = cfg.MaxDownloadBytes
	}
	return internal
}

func fromInternal(cfg config.Config) Config {
	return Config{
		CacheDir:         cfg.CacheDir,
		GoProxy:          cfg.GoProxy,
		OSVURL:           cfg.OSVURL,
		Timeout:          cfg.Timeout,
		Concurrency:      cfg.Concurrency,
		Offline:          cfg.Offline,
		GOOS:             cfg.GOOS,
		GOARCH:           cfg.GOARCH,
		BuildTags:        append([]string(nil), cfg.BuildTags...),
		MaxDownloadBytes: cfg.MaxDownloadBytes,
	}
}
