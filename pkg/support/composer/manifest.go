package composer

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// ManifestGenerator creates a Composer SBOM from composer.json and composer.lock.
type ManifestGenerator struct{}

// NewManifest creates a read-only Composer manifest generator.
func NewManifest() *ManifestGenerator { return &ManifestGenerator{} }

// Name implements sbom.Generator.
func (g *ManifestGenerator) Name() string { return "composer" }

// Detect implements sbom.Generator.
func (g *ManifestGenerator) Detect(_ context.Context, root string) (bool, error) {
	for _, name := range []string{"composer.json", "composer.lock"} {
		if ok, err := fileExists(filepath.Join(root, name)); err != nil {
			return false, err
		} else if ok {
			return true, nil
		}
	}
	return false, nil
}

type composerManifest struct {
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	Type       string            `json:"type"`
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
}

type composerLock struct {
	Packages    []composerPackage `json:"packages"`
	PackagesDev []composerPackage `json:"packages-dev"`
}

type composerPackage struct {
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	Type       string            `json:"type"`
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
	Source     *struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"source"`
	Dist *struct {
		Type   string `json:"type"`
		URL    string `json:"url"`
		Shasum string `json:"shasum"`
	} `json:"dist"`
}

// Generate implements sbom.Generator.
func (g *ManifestGenerator) Generate(_ context.Context, root string, _ sbom.Options) (*sbom.Result, error) {
	manifestPath := filepath.Join(root, "composer.json")
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("composer: read composer.json: %w", err)
	}
	var manifest composerManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return nil, fmt.Errorf("composer: parse composer.json: %w", err)
	}
	lockData, err := os.ReadFile(filepath.Join(root, "composer.lock"))
	if err != nil {
		return nil, fmt.Errorf("composer: read composer.lock: %w (run composer update first)", err)
	}
	var lock composerLock
	if err := json.Unmarshal(lockData, &lock); err != nil {
		return nil, fmt.Errorf("composer: parse composer.lock: %w", err)
	}

	mainName := strings.TrimSpace(manifest.Name)
	if mainName == "" {
		mainName = filepath.Base(root)
	}
	mainVersion := strings.TrimSpace(manifest.Version)
	if mainVersion == "" {
		mainVersion = "0.0.0"
	}
	main := sbom.NewComponent(model.EcosystemComposer, mainName, mainVersion)
	main.Main = true

	direct := make(map[string]bool)
	devDirect := make(map[string]bool)
	for name := range manifest.Require {
		if !platformPackage(name) {
			direct[name] = true
		}
	}
	for name := range manifest.RequireDev {
		if !platformPackage(name) {
			devDirect[name] = true
		}
	}
	all := append(append([]composerPackage(nil), lock.Packages...), lock.PackagesDev...)
	locked := make(map[string]composerPackage)
	components := make([]model.Component, 0, len(all))
	refs := make(map[string]string)
	for _, entry := range all {
		if entry.Name == "" || platformPackage(entry.Name) {
			continue
		}
		if _, exists := locked[entry.Name]; exists {
			continue
		}
		locked[entry.Name] = entry
		component := sbom.NewComponent(model.EcosystemComposer, entry.Name, entry.Version)
		component.Scope = model.ScopeRequired
		component.Direct = direct[entry.Name]
		if devDirect[entry.Name] {
			component.Scope = model.ScopeOptional
			component.TestOnly = true
		}
		if entry.Dist != nil && entry.Dist.Shasum != "" {
			component.Hashes = append(component.Hashes, model.Hash{Algorithm: "SHA-1", Value: entry.Dist.Shasum})
		}
		refs[entry.Name] = component.BOMRef
		components = append(components, component)
	}

	edges := make([]model.Edge, 0)
	for name := range direct {
		edges = sbom.AddEdge(edges, main.BOMRef, refs[name])
	}
	for name := range devDirect {
		edges = sbom.AddEdge(edges, main.BOMRef, refs[name])
	}
	for name, entry := range locked {
		for requirement := range entry.Require {
			if platformPackage(requirement) {
				continue
			}
			edges = sbom.AddEdge(edges, refs[name], refs[requirement])
		}
		for requirement := range entry.RequireDev {
			if platformPackage(requirement) {
				continue
			}
			edges = sbom.AddEdge(edges, refs[name], refs[requirement])
		}
	}

	sbom.SortComponents(components)
	sbom.SortEdges(edges)
	return &sbom.Result{
		SBOM: &model.SBOM{
			Main:        &main,
			Components:  components,
			Edges:       edges,
			Source:      root,
			SpecVersion: "1.7",
		},
		Path: manifestPath,
		Tool: "composer-manifest",
	}, nil
}

func platformPackage(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == "php" || lower == "hhvm" || lower == "composer" ||
		strings.HasPrefix(lower, "ext-") || strings.HasPrefix(lower, "lib-") ||
		strings.HasPrefix(lower, "composer-plugin-api") || strings.HasPrefix(lower, "composer-runtime-api")
}

func fileExists(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return !info.IsDir(), nil
}
