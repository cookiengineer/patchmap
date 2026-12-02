// Package support defines the language integration contracts used by patchmap.
package support

import (
	"context"
	"errors"
	"sync"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// ErrUnsupported is returned by integrations that do not implement a capability.
var ErrUnsupported = errors.New("capability not supported")

// Target is the object an ecosystem integration is asked to operate on.
type Target struct {
	Ecosystem  model.Ecosystem
	Component  model.Component
	Dir        string
	Repository *model.Repository
}

// SnapshotOptions controls symbol extraction.
type SnapshotOptions struct {
	GOOS         string
	GOARCH       string
	BuildTags    []string
	IncludeTests bool
	ModulePath   string
}

// Declaration is a known symbol declaration position for LSP reference lookup.
// Line and Column are one-based, matching model.Location.
type Declaration struct {
	Symbol model.SymbolRef
	File   string
	Line   int
	Column int
}

// UsageOptions controls usage analysis.
type UsageOptions struct {
	IncludeTests bool
	Patterns     []string
	Symbols      []model.SymbolRef
	Declarations []Declaration
}

// Detector detects whether a directory belongs to an ecosystem.
type Detector interface {
	Detect(ctx context.Context, dir string) (bool, error)
}

// SBOMGenerator produces a language-neutral SBOM for a target.
type SBOMGenerator interface {
	GenerateSBOM(ctx context.Context, target Target) (*model.SBOM, error)
}

// ReleaseSource lists published versions of a component.
type ReleaseSource interface {
	ListReleases(ctx context.Context, component model.Component) ([]model.Release, error)
}

// SourceFetcher downloads and extracts a release source tree.
type SourceFetcher interface {
	FetchSource(ctx context.Context, release model.Release) (*model.Source, error)
}

// SymbolExtractor produces an exported API snapshot.
type SymbolExtractor interface {
	ExtractSymbols(ctx context.Context, source *model.Source, opts SnapshotOptions) (*model.Snapshot, error)
}

// UsageAnalyzer produces a usage index for a repository.
type UsageAnalyzer interface {
	AnalyzeUsage(ctx context.Context, repo *model.Repository, opts UsageOptions) (*model.UsageIndex, error)
}

// EcosystemSupport is the full capability set implemented by a language
// integration. Integrations may return ErrUnsupported for capabilities they do
// not provide yet.
type EcosystemSupport interface {
	Name() model.Ecosystem
	Detector
	SBOMGenerator
	ReleaseSource
	SourceFetcher
	SymbolExtractor
	UsageAnalyzer
}

// Registry stores ecosystem integrations.
type Registry struct {
	mu         sync.RWMutex
	ecosystems map[model.Ecosystem]EcosystemSupport
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{ecosystems: make(map[model.Ecosystem]EcosystemSupport)}
}

// Register adds or replaces an ecosystem implementation.
func (r *Registry) Register(impl EcosystemSupport) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ecosystems[impl.Name()] = impl
}

// Get returns the implementation for an ecosystem.
func (r *Registry) Get(ecosystem model.Ecosystem) (EcosystemSupport, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	impl, ok := r.ecosystems[ecosystem]
	return impl, ok
}

// Names returns the registered ecosystem names.
func (r *Registry) Names() []model.Ecosystem {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]model.Ecosystem, 0, len(r.ecosystems))
	for name := range r.ecosystems {
		names = append(names, name)
	}
	return names
}
