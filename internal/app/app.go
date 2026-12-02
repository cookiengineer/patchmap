// Package app orchestrates SBOM generation, snapshots, usage analysis, OSV
// lookups, and risk evaluation.
package app

import (
	"context"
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
	"github.com/cookiengineer/patchmap/pkg/support/golang"
	"github.com/cookiengineer/patchmap/pkg/support/gradle"
	"github.com/cookiengineer/patchmap/pkg/support/maven"
	"github.com/cookiengineer/patchmap/pkg/support/npm"
	"github.com/cookiengineer/patchmap/pkg/support/python"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// Engine is the language-neutral analysis engine.
type Engine struct {
	Config    config.Config
	Cache     *cache.Store
	Ecosystem support.EcosystemSupport
	OSV       *osv.Client
	SBOMs     *sbom.Manager
}

// ScanOptions controls a scan.
type ScanOptions struct {
	IncludeTests      bool
	IncludePrerelease bool
	SecurityOnly      bool
	Patterns          []string
	Targets           map[string]string
}

// New creates an engine with native Go support and OSV.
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
	osvClient := osv.New(cfg.OSVURL, store, cfg.Offline)
	return &Engine{
		Config:    cfg,
		Cache:     store,
		Ecosystem: goSupport,
		OSV:       osvClient,
		SBOMs: sbom.NewManager(
			maven.New(),
			gradle.New(),
			npm.New(),
			python.New(),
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

// GenerateSBOMWith creates an SBOM using a named generator. The value "auto"
// uses the native Go generator when a go.mod is present, otherwise the first
// matching external adapter.
func (e *Engine) GenerateSBOMWith(ctx context.Context, dir, generator string) (*sbom.Result, error) {
	generator = strings.ToLower(strings.TrimSpace(generator))
	if generator == "" {
		generator = "auto"
	}
	if generator == "go" || generator == "auto" {
		detected, _ := e.Ecosystem.Detect(ctx, dir)
		if detected {
			value, err := e.Ecosystem.GenerateSBOM(ctx, support.Target{
				Ecosystem: e.Ecosystem.Name(),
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

// Inspect returns the exported API snapshot for a module version.
func (e *Engine) Inspect(ctx context.Context, modulePath, version string) (*model.Snapshot, error) {
	source, err := e.Ecosystem.FetchSource(ctx, model.Release{Module: modulePath, Version: version})
	if err != nil {
		return nil, err
	}
	return e.Ecosystem.ExtractSymbols(ctx, source, support.SnapshotOptions{
		GOOS:       e.Config.GOOS,
		GOARCH:     e.Config.GOARCH,
		BuildTags:  e.Config.BuildTags,
		ModulePath: modulePath,
	})
}

// Diff compares two module versions.
func (e *Engine) Diff(ctx context.Context, modulePath, from, to string) (*model.APIDiff, error) {
	before, err := e.Inspect(ctx, modulePath, from)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", from, err)
	}
	after, err := e.Inspect(ctx, modulePath, to)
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

	var usageIndex *model.UsageIndex
	if repoDir != "" {
		if sbom.Main != nil && sbom.Main.Ecosystem != "" && sbom.Main.Ecosystem != model.EcosystemGo {
			report.Warnings = append(report.Warnings, fmt.Sprintf("usage analysis skipped: ecosystem %s is not supported yet", sbom.Main.Ecosystem))
		} else {
			repo := &model.Repository{Dir: repoDir, ModulePath: modulePath(sbom)}
			analyzed, err := e.Ecosystem.AnalyzeUsage(ctx, repo, support.UsageOptions{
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
		if component.Ecosystem != "" && component.Ecosystem != model.EcosystemGo {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: ecosystem %s is not supported yet", component.Coordinates(), component.Ecosystem))
			continue
		}
		componentReport := model.ComponentReport{Component: component}
		currentFindings, err := e.OSV.FindingsFor(ctx, component.Module, component.Version)
		if err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: vulnerability lookup failed: %v", component.Coordinates(), err))
		}
		currentFindings = risk.AnnotateFindings(currentFindings, usageIndex)
		componentReport.CurrentFindings = currentFindings
		report.Findings = append(report.Findings, currentFindings...)

		releases, err := e.Ecosystem.ListReleases(ctx, component)
		if err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: release lookup failed: %v", component.Coordinates(), err))
			report.Components = append(report.Components, componentReport)
			continue
		}
		if latest, ok := release.Latest(releases); ok {
			componentReport.Latest = latest
		}

		fixedVersions := fixedVersions(currentFindings)
		candidates := release.Select(component.Version, releases, fixedVersions, release.Options{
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
			recommendation, err := e.evaluateCandidate(ctx, component, candidate, currentFindings, usageIndex)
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

func (e *Engine) evaluateCandidate(ctx context.Context, component model.Component, candidate model.Release, currentFindings []model.Finding, usageIndex *model.UsageIndex) (*model.Recommendation, error) {
	source, err := e.Ecosystem.FetchSource(ctx, candidate)
	if err != nil {
		return nil, fmt.Errorf("fetch source: %w", err)
	}
	candidateSnapshot, err := e.Ecosystem.ExtractSymbols(ctx, source, support.SnapshotOptions{
		GOOS:       e.Config.GOOS,
		GOARCH:     e.Config.GOARCH,
		BuildTags:  e.Config.BuildTags,
		ModulePath: component.Module,
	})
	if err != nil {
		return nil, fmt.Errorf("snapshot candidate: %w", err)
	}

	// The current snapshot is intentionally fetched lazily per candidate so a
	// missing old release does not block analysis of other components.
	currentSource, err := e.Ecosystem.FetchSource(ctx, model.Release{Module: component.Module, Version: component.Version})
	if err != nil {
		return nil, fmt.Errorf("fetch current source: %w", err)
	}
	currentSnapshot, err := e.Ecosystem.ExtractSymbols(ctx, currentSource, support.SnapshotOptions{
		GOOS:       e.Config.GOOS,
		GOARCH:     e.Config.GOARCH,
		BuildTags:  e.Config.BuildTags,
		ModulePath: component.Module,
	})
	if err != nil {
		return nil, fmt.Errorf("snapshot current: %w", err)
	}
	for _, hash := range component.Hashes {
		if hash.Algorithm != "SHA-256" || hash.Value == "" {
			continue
		}
		if err := golang.VerifySourceHash(currentSource, hash.Value); err != nil {
			return nil, fmt.Errorf("verify current source: %w", err)
		}
	}

	apiDiff := diff.Compare(currentSnapshot, candidateSnapshot)
	apiDiff = filterDiff(apiDiff, usageIndex)
	candidateFindings, err := e.OSV.FindingsFor(ctx, component.Module, candidate.Version)
	if err != nil {
		return nil, fmt.Errorf("candidate vulnerability lookup: %w", err)
	}
	recommendation := risk.Evaluate(risk.Input{
		Component:         component,
		Current:           model.Release{Module: component.Module, Version: component.Version},
		Candidate:         candidate,
		Delta:             release.DeltaBetween(component.Version, candidate.Version),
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
		return left.Candidate.Version < right.Candidate.Version
	})
}
