// Package sbom provides a runner/locator framework for external SBOM generators.
package sbom

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// ErrNoGenerator indicates that no adapter recognised the project.
var ErrNoGenerator = errors.New("no SBOM generator detected")

// Options controls an external SBOM generator.
type Options struct {
	CacheDir    string
	OutputDir   string
	Offline     bool
	Timeout     time.Duration
	Env         []string
	Verbose     bool
	ExtraArgs   []string
	AllowUpdate bool
}

// Result is the output of one external SBOM generation.
type Result struct {
	SBOM           *model.SBOM
	Path           string
	Tool           string
	Command        []string
	Warnings       []string
	WroteWorkspace bool
}

// Generator is implemented by package/build-system-specific adapters.
type Generator interface {
	Name() string
	Detect(ctx context.Context, root string) (bool, error)
	Generate(ctx context.Context, root string, opts Options) (*Result, error)
}

// Candidate is an existing SBOM file found in a project tree.
type Candidate struct {
	Path     string
	Format   string
	Tool     string
	Modified time.Time
	Fresh    bool
	Hash     string
	BOM      *model.SBOM
	Main     *model.Component
	Warning  string
}

// Manager coordinates external generators and the generic locator.
type Manager struct {
	generators []Generator
	locator    *Locator
}

// NewManager creates a manager from an ordered list of adapters.
func NewManager(generators ...Generator) *Manager {
	return &Manager{generators: generators, locator: NewLocator()}
}

// Names returns the registered generator names.
func (m *Manager) Names() []string {
	if m == nil {
		return nil
	}
	names := make([]string, 0, len(m.generators))
	for _, generator := range m.generators {
		names = append(names, generator.Name())
	}
	sort.Strings(names)
	return names
}

// Generate runs a named generator, or auto-detects one when name is empty/auto.
func (m *Manager) Generate(ctx context.Context, root, name string, opts Options) (*Result, error) {
	if m == nil || len(m.generators) == 0 {
		return nil, ErrNoGenerator
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name != "" && name != "auto" {
		for _, generator := range m.generators {
			if strings.EqualFold(generator.Name(), name) {
				return generator.Generate(ctx, root, opts)
			}
		}
		return nil, fmt.Errorf("unknown SBOM generator %q (available: %s)", name, strings.Join(m.Names(), ", "))
	}

	detected := make([]Generator, 0)
	for _, generator := range m.generators {
		ok, err := generator.Detect(ctx, root)
		if err != nil {
			continue
		}
		if ok {
			detected = append(detected, generator)
		}
	}
	if len(detected) == 0 {
		return nil, ErrNoGenerator
	}
	// Deterministic order comes from registration order. The first match wins;
	// callers can force a generator explicitly.
	return detected[0].Generate(ctx, root, opts)
}

// Detect returns the names of generators that recognise the project.
func (m *Manager) Detect(ctx context.Context, root string) ([]string, error) {
	if m == nil {
		return nil, nil
	}
	names := make([]string, 0)
	for _, generator := range m.generators {
		ok, err := generator.Detect(ctx, root)
		if err != nil {
			continue
		}
		if ok {
			names = append(names, generator.Name())
		}
	}
	return names, nil
}

// Locate finds existing SBOM files.
func (m *Manager) Locate(ctx context.Context, root string) ([]Candidate, error) {
	if m == nil || m.locator == nil {
		return nil, nil
	}
	return m.locator.Locate(ctx, root)
}
