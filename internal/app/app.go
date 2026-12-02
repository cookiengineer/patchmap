// Package app orchestrates SBOM generation, snapshots, usage analysis, OSV
// lookups, and risk evaluation.
package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/internal/config"
	"github.com/cookiengineer/patchmap/internal/diff"
	"github.com/cookiengineer/patchmap/internal/intel/osv"
	"github.com/cookiengineer/patchmap/internal/release"
	"github.com/cookiengineer/patchmap/internal/risk"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
	"github.com/cookiengineer/patchmap/pkg/support/cargo"
	"github.com/cookiengineer/patchmap/pkg/support/composer"
	"github.com/cookiengineer/patchmap/pkg/support/golang"
	"github.com/cookiengineer/patchmap/pkg/support/gradle"
	"github.com/cookiengineer/patchmap/pkg/support/maven"
	"github.com/cookiengineer/patchmap/pkg/support/npm"
	"github.com/cookiengineer/patchmap/pkg/support/nuget"
	"github.com/cookiengineer/patchmap/pkg/support/python"
	"github.com/cookiengineer/patchmap/pkg/support/ruby"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// Engine is the language-neutral analysis engine.
type Engine struct {
	Config     config.Config
	Cache      *cache.Store
	Ecosystems *support.Registry
	OSV        *osv.Client
	SBOMs      *sbom.Manager
}

// ScanOptions controls a scan.
type ScanOptions struct {
	IncludeTests      bool
	IncludePrerelease bool
	SecurityOnly      bool
	Patterns          []string
	Targets           map[string]string
}

// New creates an engine with Go, Cargo, NuGet, Composer, and Ruby support.
func New(cfg config.Config) (*Engine, error) {
	store, err := cache.New(cfg.CacheDir)
	if err != nil {
		return nil, err
	}
	goSupport, err := golang.New(golang.Options{
		CacheDir:         cfg.CacheDir,
		GoProxy:          cfg.GoProxy,
		Offline:          cfg.Offline,
		GOOS:             cfg.GOOS,
		GOARCH:           cfg.GOARCH,
		MaxDownloadBytes: cfg.MaxDownloadBytes,
	})
	if err != nil {
		return nil, err
	}
	cargoSupport, err := cargo.New(cargo.Options{
		CacheDir:         cfg.CacheDir,
		Offline:          cfg.Offline,
		Timeout:          cfg.Timeout,
		MaxDownloadBytes: cfg.MaxDownloadBytes,
	})
	if err != nil {
		return nil, err
	}
	nugetSupport, err := nuget.New(nuget.Options{
		CacheDir:         cfg.CacheDir,
		Offline:          cfg.Offline,
		Timeout:          cfg.Timeout,
		MaxDownloadBytes: cfg.MaxDownloadBytes,
	})
	if err != nil {
		return nil, err
	}
	composerSupport, err := composer.New(composer.Options{
		CacheDir:         cfg.CacheDir,
		Offline:          cfg.Offline,
		Timeout:          cfg.Timeout,
		MaxDownloadBytes: cfg.MaxDownloadBytes,
	})
	if err != nil {
		return nil, err
	}
	rubySupport, err := ruby.New(ruby.Options{
		CacheDir:         cfg.CacheDir,
		Offline:          cfg.Offline,
		Timeout:          cfg.Timeout,
		MaxDownloadBytes: cfg.MaxDownloadBytes,
	})
	if err != nil {
		return nil, err
	}

	registry := support.NewRegistry()
	registry.Register(goSupport)
	registry.Register(cargoSupport)
	registry.Register(nugetSupport)
	registry.Register(composerSupport)
	registry.Register(rubySupport)

	return &Engine{
		Config:     cfg,
		Cache:      store,
		Ecosystems: registry,
		OSV:        osv.New(cfg.OSVURL, store, cfg.Offline),
		SBOMs: sbom.NewManager(
			maven.New(),
			gradle.New(),
			npm.New(),
			python.New(),
			cargo.NewManifest(),
			nuget.NewManifest(),
			composer.NewManifest(),
			ruby.NewManifest(),
			cargo.NewCycloneDX(),
			nuget.NewCycloneDX(),
			composer.NewCycloneDX(),
			ruby.NewCycloneDX(),
		),
	}, nil
}

// GenerateSBOM creates an SBOM for a local repository, auto-detecting the
// ecosystem-specific generator.
func (e *Engine) GenerateSBOM(ctx context.Context, dir string) (*model.SBOM, error) {
	result, err := e.GenerateSBOMWith(ctx, dir, "auto")
	if err != nil {
		return nil, err
	}
	return result.SBOM, nil
}

// GenerateSBOMWith creates an SBOM using a named generator. Ecosystem names use
// the read-only manifest adapter; tool-specific names such as cyclonedx-cargo
// use the external adapter.
func (e *Engine) GenerateSBOMWith(ctx context.Context, dir, generator string) (*sbom.Result, error) {
	generator = strings.ToLower(strings.TrimSpace(generator))
	if generator == "" {
		generator = "auto"
	}
	if generator == "go" || generator == "auto" {
		if impl, ok := e.supportFor(model.EcosystemGo); ok {
			detected, _ := impl.Detect(ctx, dir)
			if detected {
				value, err := impl.GenerateSBOM(ctx, support.Target{
					Ecosystem: impl.Name(),
					Dir:       dir,
					Repository: &model.Repository{
						Dir: dir,
					},
				})
				if err != nil {
					return nil, err
				}
				return &sbom.Result{SBOM: value, Tool: "native-go", Command: []string{"go", "list", "-m", "json", "all"}}, nil
			}
		}
	}
	if generator == "go" {
		return nil, fmt.Errorf("go generator requested, but %s is not a Go module", dir)
	}
	if e.SBOMs == nil {
		return nil, sbom.ErrNoGenerator
	}
	return e.SBOMs.Generate(ctx, dir, generator, sbom.Options{
		CacheDir: e.Config.CacheDir,
		Offline:  e.Config.Offline,
		Timeout:  e.Config.Timeout,
	})
}

// LocateSBOMs finds existing CycloneDX documents in a project tree.
func (e *Engine) LocateSBOMs(ctx context.Context, dir string) ([]sbom.Candidate, error) {
	if e.SBOMs == nil {
		return nil, nil
	}
	return e.SBOMs.Locate(ctx, dir)
}

// Inspect returns the exported API snapshot for a Go module release.
func (e *Engine) Inspect(ctx context.Context, modulePath, version string) (*model.Snapshot, error) {
	return e.InspectEcosystem(ctx, model.EcosystemGo, modulePath, version)
}

// InspectEcosystem returns the exported API snapshot for an ecosystem release.
func (e *Engine) InspectEcosystem(ctx context.Context, ecosystem model.Ecosystem, modulePath, version string) (*model.Snapshot, error) {
	impl, ok := e.supportFor(ecosystem)
	if !ok {
		return nil, fmt.Errorf("inspect: ecosystem %s is not supported", ecosystem)
	}
	source, err := impl.FetchSource(ctx, model.Release{Module: modulePath, Version: version})
	if err != nil {
		if errors.Is(err, support.ErrUnsupported) {
			return nil, fmt.Errorf("inspect: source fetching is not supported for %s", ecosystem)
		}
		return nil, err
	}
	return impl.ExtractSymbols(ctx, source, support.SnapshotOptions{
		GOOS:       e.Config.GOOS,
		GOARCH:     e.Config.GOARCH,
		BuildTags:  e.Config.BuildTags,
		ModulePath: modulePath,
	})
}

// Diff compares two Go module releases.
func (e *Engine) Diff(ctx context.Context, modulePath, from, to string) (*model.APIDiff, error) {
	return e.DiffEcosystem(ctx, model.EcosystemGo, modulePath, from, to)
}

// DiffEcosystem compares two module releases in an ecosystem.
func (e *Engine) DiffEcosystem(ctx context.Context, ecosystem model.Ecosystem, modulePath, from, to string) (*model.APIDiff, error) {
	before, err := e.InspectEcosystem(ctx, ecosystem, modulePath, from)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", from, err)
	}
	after, err := e.InspectEcosystem(ctx, ecosystem, modulePath, to)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", to, err)
	}
	return diff.Compare(before, after), nil
}

// Scan analyzes an SBOM. If repoDir is non-empty, usage analysis is performed.
func (e *Engine) Scan(ctx context.Context, sbom *model.SBOM, repoDir string, opts ScanOptions) (*model.Report, error) {
	if sbom == nil {
		return nil, fmt.Errorf("scan: SBOM is nil")
	}
	if repoDir != "" {
		if absolute, err := filepath.Abs(repoDir); err == nil {
			repoDir = absolute
		}
	}
	report := &model.Report{
		SchemaVersion: "patchmap.report/v1",
		Repository:    repoDir,
		SBOM:          sbom,
	}

	mainEcosystem := model.EcosystemGo
	if sbom.Main != nil && sbom.Main.Ecosystem != "" {
		mainEcosystem = sbom.Main.Ecosystem
	}
	mainSupport, mainSupported := e.supportFor(mainEcosystem)

	var usageIndex *model.UsageIndex
	if repoDir != "" {
		switch {
		case !mainSupported:
			report.Warnings = append(report.Warnings, fmt.Sprintf("usage analysis skipped: ecosystem %s is not supported", mainEcosystem))
		case mainEcosystem == model.EcosystemGo:
			repo := &model.Repository{Dir: repoDir, ModulePath: modulePath(sbom)}
			analyzed, err := mainSupport.AnalyzeUsage(ctx, repo, support.UsageOptions{
				IncludeTests: opts.IncludeTests,
				Patterns:     opts.Patterns,
			})
			if err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("usage analysis failed: %v", err))
			} else {
				usageIndex = analyzed
				if len(analyzed.LoadErrors) > 0 {
					report.Warnings = append(report.Warnings, fmt.Sprintf("usage analysis reported %d load errors", len(analyzed.LoadErrors)))
				}
			}
		}
	}

	components := append([]model.Component(nil), sbom.Components...)
	sort.Slice(components, func(i, j int) bool {
		if components[i].Module == components[j].Module {
			return components[i].Version < components[j].Version
		}
		return components[i].Module < components[j].Module
	})

	for _, component := range components {
		if component.Main || component.Module == "" || component.Version == "" {
			continue
		}
		ecosystem := component.Ecosystem
		if ecosystem == "" {
			ecosystem = model.EcosystemGo
			component.Ecosystem = ecosystem
		}
		componentReport := model.ComponentReport{Component: component}
		currentFindings, err := e.OSV.FindingsForEcosystem(ctx, ecosystem, component.Module, component.Version)
		if err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: vulnerability lookup failed: %v", component.Coordinates(), err))
		}
		impl, supported := e.supportFor(ecosystem)
		componentUsage := usageIndex
		var currentSource *model.Source
		var currentSnapshot *model.Snapshot

		if repoDir != "" && supported && ecosystem != model.EcosystemGo {
			currentSource, currentSnapshot, componentUsage, err = e.analyzeComponentUsage(ctx, impl, component, repoDir, opts.IncludeTests, usageIndex)
			if err != nil {
				if !errors.Is(err, support.ErrUnsupported) {
					report.Warnings = append(report.Warnings, fmt.Sprintf("%s: usage analysis failed: %v", component.Coordinates(), err))
				}
				componentUsage = nil
			}
		}

		currentFindings = risk.AnnotateFindings(currentFindings, componentUsage)
		componentReport.CurrentFindings = currentFindings
		report.Findings = append(report.Findings, currentFindings...)

		if !supported {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: ecosystem %s analysis is not supported yet", component.Coordinates(), ecosystem))
			report.Components = append(report.Components, componentReport)
			continue
		}
		releases, err := impl.ListReleases(ctx, component)
		if err != nil {
			if !errors.Is(err, support.ErrUnsupported) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("%s: release lookup failed: %v", component.Coordinates(), err))
			}
			report.Components = append(report.Components, componentReport)
			continue
		}
		scheme := release.SchemeFor(ecosystem)
		if latest, ok := release.LatestWith(scheme, releases); ok {
			componentReport.Latest = latest
		}

		fixedVersions := fixedVersions(currentFindings)
		candidates := release.SelectWith(scheme, component.Version, releases, fixedVersions, release.Options{
			IncludePrerelease: opts.IncludePrerelease,
			SecurityOnly:      opts.SecurityOnly,
		})
		if target, ok := opts.Targets[component.Module]; ok && target != "" {
			if candidate, found := releaseByVersion(releases, target); found {
				candidates = []model.Release{candidate}
			} else {
				candidates = []model.Release{{Module: component.Module, Version: target}}
			}
		}
		for _, candidate := range candidates {
			recommendation, err := e.evaluateCandidate(ctx, impl, component, candidate, currentFindings, componentUsage, currentSource, currentSnapshot)
			if err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("%s -> %s: %v", component.Coordinates(), candidate.Version, err))
				continue
			}
			componentReport.Recommendations = append(componentReport.Recommendations, *recommendation)
		}
		sortRecommendations(componentReport.Recommendations)
		report.Components = append(report.Components, componentReport)
	}

	sort.Slice(report.Findings, func(i, j int) bool { return report.Findings[i].ID < report.Findings[j].ID })
	return report, nil
}

func (e *Engine) analyzeComponentUsage(ctx context.Context, impl support.EcosystemSupport, component model.Component, repoDir string, includeTests bool, fallback *model.UsageIndex) (*model.Source, *model.Snapshot, *model.UsageIndex, error) {
	source, err := impl.FetchSource(ctx, model.Release{Module: component.Module, Version: component.Version})
	if err != nil {
		return nil, nil, fallback, err
	}
	snapshotValue, err := impl.ExtractSymbols(ctx, source, support.SnapshotOptions{
		GOOS:       e.Config.GOOS,
		GOARCH:     e.Config.GOARCH,
		BuildTags:  e.Config.BuildTags,
		ModulePath: component.Module,
	})
	if err != nil {
		return source, nil, fallback, err
	}
	declarations := declarationsFromSnapshot(snapshotValue, source.Dir)
	if len(declarations) == 0 {
		return source, snapshotValue, fallback, nil
	}
	analyzed, err := impl.AnalyzeUsage(ctx, &model.Repository{Dir: repoDir, ModulePath: component.Module}, support.UsageOptions{
		IncludeTests: includeTests,
		Declarations: declarations,
	})
	if err != nil {
		return source, snapshotValue, fallback, err
	}
	return source, snapshotValue, analyzed, nil
}

func (e *Engine) evaluateCandidate(ctx context.Context, impl support.EcosystemSupport, component model.Component, candidate model.Release, currentFindings []model.Finding, usageIndex *model.UsageIndex, currentSource *model.Source, currentSnapshot *model.Snapshot) (*model.Recommendation, error) {
	candidateSource, err := impl.FetchSource(ctx, candidate)
	if err != nil {
		if errors.Is(err, support.ErrUnsupported) {
			return nil, fmt.Errorf("source fetching is not supported for %s", component.Ecosystem)
		}
		return nil, fmt.Errorf("fetch source: %w", err)
	}
	candidateSnapshot, err := impl.ExtractSymbols(ctx, candidateSource, support.SnapshotOptions{
		GOOS:       e.Config.GOOS,
		GOARCH:     e.Config.GOARCH,
		BuildTags:  e.Config.BuildTags,
		ModulePath: component.Module,
	})
	if err != nil {
		if errors.Is(err, support.ErrUnsupported) {
			return nil, fmt.Errorf("symbol extraction is not supported for %s", component.Ecosystem)
		}
		return nil, fmt.Errorf("snapshot candidate: %w", err)
	}

	if currentSource == nil || currentSnapshot == nil {
		currentSource, err = impl.FetchSource(ctx, model.Release{Module: component.Module, Version: component.Version})
		if err != nil {
			return nil, fmt.Errorf("fetch current source: %w", err)
		}
		currentSnapshot, err = impl.ExtractSymbols(ctx, currentSource, support.SnapshotOptions{
			GOOS:       e.Config.GOOS,
			GOARCH:     e.Config.GOARCH,
			BuildTags:  e.Config.BuildTags,
			ModulePath: component.Module,
		})
		if err != nil {
			return nil, fmt.Errorf("snapshot current: %w", err)
		}
	}
	if component.Ecosystem == "" || component.Ecosystem == model.EcosystemGo {
		for _, hash := range component.Hashes {
			if hash.Algorithm != "SHA-256" || hash.Value == "" {
				continue
			}
			if err := golang.VerifySourceHash(currentSource, hash.Value); err != nil {
				return nil, fmt.Errorf("verify current source: %w", err)
			}
		}
	}

	apiDiff := diff.Compare(currentSnapshot, candidateSnapshot)
	apiDiff = filterDiff(apiDiff, usageIndex)
	candidateFindings, err := e.OSV.FindingsForEcosystem(ctx, component.Ecosystem, component.Module, candidate.Version)
	if err != nil {
		return nil, fmt.Errorf("candidate vulnerability lookup: %w", err)
	}
	recommendation := risk.Evaluate(risk.Input{
		Component:         component,
		Current:           model.Release{Module: component.Module, Version: component.Version},
		Candidate:         candidate,
		Delta:             release.DeltaBetweenWith(release.SchemeFor(component.Ecosystem), component.Version, candidate.Version),
		Diff:              apiDiff,
		Usage:             usageIndex,
		CurrentFindings:   currentFindings,
		CandidateFindings: candidateFindings,
		Verified:          true,
	})
	return &recommendation, nil
}

func filterDiff(apiDiff *model.APIDiff, usageIndex *model.UsageIndex) *model.APIDiff {
	if apiDiff == nil || usageIndex == nil {
		return apiDiff
	}
	if len(usageIndex.Packages) == 0 {
		// LSP-backed usage indexes currently collect symbol references but not
		// import lists. Do not drop every package in that case.
		return apiDiff
	}
	imported := make(map[string]bool)
	for _, imports := range usageIndex.Packages {
		for _, path := range imports {
			imported[path] = true
		}
	}
	filtered := *apiDiff
	filtered.Packages = nil
	filtered.Summary = model.DiffSummary{}
	for _, pkg := range apiDiff.Packages {
		if !imported[pkg.Package] {
			continue
		}
		filtered.Packages = append(filtered.Packages, pkg)
		filtered.Summary.Packages++
		for _, change := range pkg.Changes {
			switch change.Kind {
			case model.ChangeAdded:
				filtered.Summary.Added++
			case model.ChangeRemoved:
				filtered.Summary.Removed++
			case model.ChangeChanged:
				filtered.Summary.Changed++
			}
			if change.BodyChanged {
				filtered.Summary.BodyChanged++
			}
			if change.Breaking {
				filtered.Summary.Breaking++
			}
		}
	}
	return &filtered
}

func declarationsFromSnapshot(snapshotValue *model.Snapshot, sourceDir string) []support.Declaration {
	if snapshotValue == nil {
		return nil
	}
	declarations := make([]support.Declaration, 0)
	for _, pkg := range snapshotValue.Packages {
		for _, symbol := range pkg.Symbols {
			if symbol.Position.File == "" || symbol.Position.Line <= 0 || symbol.Position.Column <= 0 {
				continue
			}
			file := symbol.Position.File
			if !filepath.IsAbs(file) {
				file = filepath.Join(sourceDir, filepath.FromSlash(file))
			}
			declarations = append(declarations, support.Declaration{
				Symbol: symbol.Ref,
				File:   file,
				Line:   symbol.Position.Line,
				Column: symbol.Position.Column,
			})
		}
	}
	return declarations
}

func (e *Engine) supportFor(ecosystem model.Ecosystem) (support.EcosystemSupport, bool) {
	if e.Ecosystems == nil {
		return nil, false
	}
	if ecosystem == "" {
		ecosystem = model.EcosystemGo
	}
	return e.Ecosystems.Get(ecosystem)
}

func releaseByVersion(releases []model.Release, version string) (model.Release, bool) {
	for _, candidate := range releases {
		if candidate.Version == version {
			return candidate, true
		}
	}
	return model.Release{}, false
}

func fixedVersions(findings []model.Finding) []string {
	result := make([]string, 0)
	for _, finding := range findings {
		result = append(result, finding.FixedVersions...)
	}
	return result
}

func modulePath(sbom *model.SBOM) string {
	if sbom.Main != nil {
		return sbom.Main.Module
	}
	return ""
}

func sortRecommendations(recommendations []model.Recommendation) {
	sort.Slice(recommendations, func(i, j int) bool {
		left, right := recommendations[i], recommendations[j]
		if left.Candidate.Version == right.Candidate.Version {
			return left.Verdict < right.Verdict
		}
		return release.Compare(left.Component.Ecosystem, left.Candidate.Version, right.Candidate.Version) < 0
	})
}
