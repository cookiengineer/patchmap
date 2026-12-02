package lint

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/cookiengineer/patchmap/internal/diff"
	"github.com/cookiengineer/patchmap/internal/release"
	"github.com/cookiengineer/patchmap/internal/risk"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
	"github.com/cookiengineer/patchmap/pkg/support/lsp"
)

// LSPOptions controls source-pair LSP linting.
type LSPOptions struct {
	Profile          lsp.Profile
	RepoDir          string
	Component        model.Component
	CurrentVersion   string
	CandidateVersion string
	CurrentSource    *model.Source
	CandidateSource  *model.Source
	IncludeTests     bool
	ProviderOptions  lsp.Options
}

// LSP compares two dependency source trees with a language server, maps the
// changed symbols to repository references, and returns source diagnostics.
func LSP(ctx context.Context, opts LSPOptions) ([]model.Diagnostic, error) {
	if opts.Profile.Name == "" {
		return nil, fmt.Errorf("lsp lint: profile is required")
	}
	if opts.RepoDir == "" {
		return nil, fmt.Errorf("lsp lint: repository directory is required")
	}
	if opts.CurrentSource == nil || opts.CandidateSource == nil {
		return nil, fmt.Errorf("lsp lint: current and candidate sources are required")
	}
	repoDir, err := filepath.Abs(opts.RepoDir)
	if err != nil {
		repoDir = opts.RepoDir
	}
	opts.RepoDir = repoDir
	if absolute, err := filepath.Abs(opts.CurrentSource.Dir); err == nil {
		opts.CurrentSource.Dir = absolute
	}
	if absolute, err := filepath.Abs(opts.CandidateSource.Dir); err == nil {
		opts.CandidateSource.Dir = absolute
	}
	component := opts.Component
	if component.Module == "" {
		component.Module = opts.CurrentSource.Component.Module
	}
	component.Ecosystem = opts.Profile.Ecosystem
	currentSource := opts.CurrentSource
	candidateSource := opts.CandidateSource
	currentSource.Component.Module = component.Module
	currentSource.Component.Ecosystem = opts.Profile.Ecosystem
	candidateSource.Component.Module = component.Module
	candidateSource.Component.Ecosystem = opts.Profile.Ecosystem
	if opts.CurrentVersion != "" {
		currentSource.Component.Version = opts.CurrentVersion
	}
	if opts.CandidateVersion != "" {
		candidateSource.Component.Version = opts.CandidateVersion
	}

	provider := &lsp.Provider{Profile: opts.Profile, Options: opts.ProviderOptions}
	currentSnapshot, err := provider.ExtractSymbols(ctx, currentSource, support.SnapshotOptions{
		ModulePath:   component.Module,
		IncludeTests: opts.IncludeTests,
	})
	if err != nil {
		return nil, fmt.Errorf("lsp lint current source: %w", err)
	}
	candidateSnapshot, err := provider.ExtractSymbols(ctx, candidateSource, support.SnapshotOptions{
		ModulePath:   component.Module,
		IncludeTests: opts.IncludeTests,
	})
	if err != nil {
		return nil, fmt.Errorf("lsp lint candidate source: %w", err)
	}

	apiDiff := diff.Compare(currentSnapshot, candidateSnapshot)
	declarations := declarationsForChanges(apiDiff, currentSource.Dir)
	var usageIndex *model.UsageIndex
	if len(declarations) > 0 {
		usageIndex, err = provider.AnalyzeUsage(ctx, &model.Repository{
			Dir:        opts.RepoDir,
			ModulePath: component.Module,
		}, support.UsageOptions{
			IncludeTests: opts.IncludeTests,
			Declarations: declarations,
		})
		if err != nil {
			return nil, fmt.Errorf("lsp lint usage: %w", err)
		}
	}

	currentVersion := currentSource.Component.Version
	candidateVersion := candidateSource.Component.Version
	recommendation := risk.Evaluate(risk.Input{
		Component: component,
		Current:   model.Release{Module: component.Module, Version: currentVersion},
		Candidate: model.Release{Module: component.Module, Version: candidateVersion},
		Delta:     release.DeltaBetween(currentVersion, candidateVersion),
		Diff:      apiDiff,
		Usage:     usageIndex,
		Verified:  true,
	})
	report := &model.Report{
		SchemaVersion: "patchmap.report/v1",
		Repository:    opts.RepoDir,
		Components: []model.ComponentReport{{
			Component:       component,
			Recommendations: []model.Recommendation{recommendation},
		}},
	}
	return FromReport(report, Options{}), nil
}

func declarationsForChanges(apiDiff *model.APIDiff, sourceDir string) []support.Declaration {
	if apiDiff == nil {
		return nil
	}
	seen := make(map[string]bool)
	declarations := make([]support.Declaration, 0)
	for _, pkg := range apiDiff.Packages {
		for _, change := range pkg.Changes {
			if change.Before == nil {
				continue
			}
			key := change.Ref.Key()
			if seen[key] {
				continue
			}
			seen[key] = true
			declarations = append(declarations, support.Declaration{
				Symbol: change.Ref,
				File:   filepath.Join(sourceDir, filepath.FromSlash(change.Before.Position.File)),
				Line:   change.Before.Position.Line,
				Column: change.Before.Position.Column,
			})
		}
	}
	return declarations
}
