package cargo

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// ManifestGenerator creates a Cargo SBOM by reading Cargo.toml and Cargo.lock.
type ManifestGenerator struct{}

// NewManifest creates a read-only Cargo manifest generator.
func NewManifest() *ManifestGenerator { return &ManifestGenerator{} }

// Name implements sbom.Generator.
func (g *ManifestGenerator) Name() string { return "cargo" }

// Detect implements sbom.Generator.
func (g *ManifestGenerator) Detect(_ context.Context, root string) (bool, error) {
	return fileExists(filepath.Join(root, "Cargo.toml"))
}

type cargoManifest struct {
	Package struct {
		Name    string `toml:"name"`
		Version string `toml:"version"`
	} `toml:"package"`
	Workspace struct {
		Members []string `toml:"members"`
		Package struct {
			Version string `toml:"version"`
		} `toml:"package"`
	} `toml:"workspace"`
	Dependencies      map[string]any `toml:"dependencies"`
	DevDependencies   map[string]any `toml:"dev-dependencies"`
	BuildDependencies map[string]any `toml:"build-dependencies"`
	Target            map[string]struct {
		Dependencies      map[string]any `toml:"dependencies"`
		DevDependencies   map[string]any `toml:"dev-dependencies"`
		BuildDependencies map[string]any `toml:"build-dependencies"`
	} `toml:"target"`
}

type cargoLock struct {
	Version int           `toml:"version"`
	Package []cargoLocked `toml:"package"`
}

type cargoLocked struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Checksum     string   `toml:"checksum"`
	Dependencies []string `toml:"dependencies"`
}

// Generate implements sbom.Generator.
func (g *ManifestGenerator) Generate(_ context.Context, root string, _ sbom.Options) (*sbom.Result, error) {
	manifestPath := filepath.Join(root, "Cargo.toml")
	lockPath := filepath.Join(root, "Cargo.lock")
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("cargo: read Cargo.toml: %w", err)
	}
	var manifest cargoManifest
	if err := toml.Unmarshal(manifestData, &manifest); err != nil {
		return nil, fmt.Errorf("cargo: parse Cargo.toml: %w", err)
	}
	lockData, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, fmt.Errorf("cargo: read Cargo.lock: %w (run cargo generate-lockfile first)", err)
	}
	var lock cargoLock
	if err := toml.Unmarshal(lockData, &lock); err != nil {
		return nil, fmt.Errorf("cargo: parse Cargo.lock: %w", err)
	}

	mainName := manifest.Package.Name
	mainVersion := manifest.Package.Version
	if mainVersion == "" {
		mainVersion = manifest.Workspace.Package.Version
	}
	if mainName == "" {
		mainName = filepath.Base(root)
	}
	if mainVersion == "" {
		mainVersion = "0.0.0"
	}
	main := sbom.NewComponent(model.EcosystemCargo, mainName, mainVersion)
	main.Main = true

	byName := make(map[string][]cargoLocked)
	refs := make(map[string]string)
	for _, entry := range lock.Package {
		byName[entry.Name] = append(byName[entry.Name], entry)
		if entry.Name == mainName && (entry.Version == mainVersion || entry.Source == "") {
			refs[entry.Name+"@"+entry.Version] = main.BOMRef
		}
	}
	// Workspace members have no source and are part of the project, not
	// external components. Map them to the main BOM reference for edges.
	for _, entry := range lock.Package {
		if entry.Source == "" && refs[entry.Name+"@"+entry.Version] == "" {
			refs[entry.Name+"@"+entry.Version] = main.BOMRef
		}
	}

	devDependencies := make(map[string]bool)
	for name := range dependencyNames(manifest.DevDependencies) {
		devDependencies[name] = true
	}
	for _, target := range manifest.Target {
		for name := range dependencyNames(target.DevDependencies) {
			devDependencies[name] = true
		}
	}
	directDependencies := dependencyNames(manifest.Dependencies)
	for _, target := range manifest.Target {
		for name, hint := range dependencyNames(target.Dependencies) {
			directDependencies[name] = hint
		}
	}
	for name, hint := range dependencyNames(manifest.BuildDependencies) {
		directDependencies[name] = hint
	}

	components := make([]model.Component, 0, len(lock.Package))
	for _, entry := range lock.Package {
		if entry.Source == "" {
			continue
		}
		component := sbom.NewComponent(model.EcosystemCargo, entry.Name, entry.Version)
		component.Scope = model.ScopeRequired
		if entry.Checksum != "" {
			component.Hashes = append(component.Hashes, model.Hash{Algorithm: "SHA-256", Value: entry.Checksum})
		}
		if _, ok := devDependencies[entry.Name]; ok {
			if _, runtime := directDependencies[entry.Name]; !runtime {
				component.Scope = model.ScopeOptional
				component.TestOnly = true
			}
		}
		if refs[entry.Name+"@"+entry.Version] == "" {
			refs[entry.Name+"@"+entry.Version] = component.BOMRef
		}
		components = append(components, component)
	}

	edges := make([]model.Edge, 0)
	for name := range directDependencies {
		if target, ok := resolveCargoPackage(byName, name, ""); ok {
			edges = sbom.AddEdge(edges, main.BOMRef, refs[target.Name+"@"+target.Version])
		}
	}
	for _, entry := range lock.Package {
		from := refs[entry.Name+"@"+entry.Version]
		if from == "" {
			continue
		}
		for _, dependency := range entry.Dependencies {
			name, version := parseCargoDependency(dependency)
			target, ok := resolveCargoPackage(byName, name, version)
			if !ok {
				continue
			}
			edges = sbom.AddEdge(edges, from, refs[target.Name+"@"+target.Version])
		}
	}

	for index := range components {
		for _, edge := range edges {
			if edge.From == main.BOMRef && edge.To == components[index].BOMRef {
				components[index].Direct = true
			}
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
		Tool: "cargo-manifest",
	}, nil
}

func dependencyNames(dependencies map[string]any) map[string]string {
	result := make(map[string]string)
	for name, value := range dependencies {
		realName := name
		hint := ""
		switch typed := value.(type) {
		case string:
			hint = typed
		case map[string]any:
			if packageName, ok := typed["package"].(string); ok && packageName != "" {
				realName = packageName
			}
			if version, ok := typed["version"].(string); ok {
				hint = version
			}
		}
		result[realName] = hint
	}
	return result
}

func resolveCargoPackage(packages map[string][]cargoLocked, name, version string) (cargoLocked, bool) {
	candidates := packages[name]
	for _, candidate := range candidates {
		if version == "" || candidate.Version == version {
			return candidate, true
		}
	}
	if len(candidates) > 0 {
		return candidates[0], true
	}
	return cargoLocked{}, false
}

func parseCargoDependency(value string) (string, string) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return "", ""
	}
	name := fields[0]
	if len(fields) > 1 && !strings.HasPrefix(fields[1], "(") {
		return name, fields[1]
	}
	return name, ""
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
