// Package patchmap is the embeddable Go API for patchmap.
//
// The CLI is a thin wrapper around this package. Language integrations are
// exposed through package support and pkg/model.
package patchmap

import (
	"context"
	"fmt"
	"time"

	"github.com/cookiengineer/patchmap/internal/app"
	"github.com/cookiengineer/patchmap/internal/config"
	"github.com/cookiengineer/patchmap/internal/lint"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/lsp"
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

// Engine is a language-neutral analysis engine with native Go support and
// Cargo, NuGet, Composer, and RubyGems adapters.
type Engine struct {
	inner *app.Engine
}

// ScanOptions controls a scan.
type ScanOptions struct {
	IncludeTests      bool
	IncludePrerelease bool
	SecurityOnly      bool
	Patterns          []string
	Targets           map[string]string
}

// LintOptions controls linter diagnostic generation.
type LintOptions struct {
	Security bool
	FailOn   string
}

// LSPLintOptions controls source-pair LSP linting.
type LSPLintOptions struct {
	Profile          string
	RepoDir          string
	Module           string
	FromSource       string
	ToSource         string
	CurrentVersion   string
	CandidateVersion string
	IncludeTests     bool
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

// Inspect returns the exported API snapshot for a Go module release.
func (e *Engine) Inspect(ctx context.Context, modulePath, version string) (*model.Snapshot, error) {
	return e.inner.Inspect(ctx, modulePath, version)
}

// InspectEcosystem returns the exported API snapshot for an ecosystem release.
func (e *Engine) InspectEcosystem(ctx context.Context, ecosystem model.Ecosystem, modulePath, version string) (*model.Snapshot, error) {
	return e.inner.InspectEcosystem(ctx, ecosystem, modulePath, version)
}

// Diff compares two Go module releases.
func (e *Engine) Diff(ctx context.Context, modulePath, from, to string) (*model.APIDiff, error) {
	return e.inner.Diff(ctx, modulePath, from, to)
}

// DiffEcosystem compares two module releases in an ecosystem.
func (e *Engine) DiffEcosystem(ctx context.Context, ecosystem model.Ecosystem, modulePath, from, to string) (*model.APIDiff, error) {
	return e.inner.DiffEcosystem(ctx, ecosystem, modulePath, from, to)
}

// Scan analyses an SBOM. If repoDir is non-empty, usage analysis is performed.
func (e *Engine) Scan(ctx context.Context, sbom *model.SBOM, repoDir string, opts ScanOptions) (*model.Report, error) {
	return e.inner.Scan(ctx, sbom, repoDir, app.ScanOptions{
		IncludeTests:      opts.IncludeTests,
		IncludePrerelease: opts.IncludePrerelease,
		SecurityOnly:      opts.SecurityOnly,
		Patterns:          opts.Patterns,
		Targets:           opts.Targets,
	})
}

// Lint returns linter-style diagnostics for a report.
func (e *Engine) Lint(ctx context.Context, sbom *model.SBOM, repoDir string, scanOpts ScanOptions, opts LintOptions) ([]model.Diagnostic, error) {
	report, err := e.Scan(ctx, sbom, repoDir, scanOpts)
	if err != nil {
		return nil, err
	}
	return lint.FromReport(report, lint.Options{
		Security: opts.Security,
		FailOn:   opts.FailOn,
		Targets:  scanOpts.Targets,
	}), nil
}

// LintLSP compares two local dependency source trees with a language server.
func (e *Engine) LintLSP(ctx context.Context, opts LSPLintOptions) ([]model.Diagnostic, error) {
	profile, ok := lsp.ProfileByName(opts.Profile)
	if !ok {
		return nil, fmt.Errorf("unknown LSP profile %q", opts.Profile)
	}
	module := opts.Module
	if module == "" {
		module = lsp.ModuleName(opts.FromSource, profile)
	}
	return lint.LSP(ctx, lint.LSPOptions{
		Profile:          profile,
		RepoDir:          opts.RepoDir,
		Component:        model.Component{Ecosystem: profile.Ecosystem, Module: module},
		CurrentVersion:   opts.CurrentVersion,
		CandidateVersion: opts.CandidateVersion,
		CurrentSource:    &model.Source{Component: model.Component{Ecosystem: profile.Ecosystem, Module: module, Version: opts.CurrentVersion}, Dir: opts.FromSource},
		CandidateSource:  &model.Source{Component: model.Component{Ecosystem: profile.Ecosystem, Module: module, Version: opts.CandidateVersion}, Dir: opts.ToSource},
		IncludeTests:     opts.IncludeTests,
		ProviderOptions:  lsp.Options{CacheDir: e.inner.Config.CacheDir, Timeout: e.inner.Config.Timeout},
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

// LSPProfiles returns the built-in language-server profiles.
func LSPProfiles() []lsp.Profile {
	return lsp.BuiltinProfiles()
}

// NewLSPProvider creates a symbol/usage provider for a language profile.
func NewLSPProvider(name string, opts lsp.Options) (*lsp.Provider, error) {
	return lsp.NewProvider(name, opts)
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
