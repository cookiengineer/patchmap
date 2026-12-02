package ruby

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// ManifestGenerator creates a RubyGems SBOM from Gemfile.lock and gemspec data.
type ManifestGenerator struct{}

// NewManifest creates a read-only Ruby manifest generator.
func NewManifest() *ManifestGenerator { return &ManifestGenerator{} }

// Name implements sbom.Generator.
func (g *ManifestGenerator) Name() string { return "gem" }

// Detect implements sbom.Generator.
func (g *ManifestGenerator) Detect(_ context.Context, root string) (bool, error) {
	for _, name := range []string{"Gemfile.lock", "Gemfile"} {
		if ok, err := fileExists(filepath.Join(root, name)); err != nil {
			return false, err
		} else if ok {
			return true, nil
		}
	}
	matches, _ := filepath.Glob(filepath.Join(root, "*.gemspec"))
	if len(matches) > 0 {
		return true, nil
	}
	return false, nil
}

type gemSpec struct {
	Name         string
	Version      string
	Dependencies []string
	Local        bool
}

type gemLock struct {
	Specs        map[string]*gemSpec
	Order        []string
	Direct       map[string]bool
	Checksums    map[string]string
	LocalMain    string
	LocalVer     string
	HasLocalMain bool
}

var (
	specPattern       = regexp.MustCompile(`^ {4}([^\s(]+) \(([^)]+)\)\s*$`)
	dependencyPattern = regexp.MustCompile(`^ {6}([^\s(]+)`)
	directPattern     = regexp.MustCompile(`^ {2}([^\s(]+)`)
	checksumPattern   = regexp.MustCompile(`^ {2}([^\s(]+) \(([^)]+)\)\s+sha256=([0-9a-fA-F]+)`)
	remotePattern     = regexp.MustCompile(`^ {2}remote:\s*(.+)$`)
	namePattern       = regexp.MustCompile(`(?m)^\s*spec\.name\s*=\s*["']([^"']+)["']`)
	versionPattern    = regexp.MustCompile(`(?m)^\s*spec\.version\s*=\s*(?:["']([^"']+)["']|Gem::Version\.new\(["']([^"']+)["']\))`)
)

// Generate implements sbom.Generator.
func (g *ManifestGenerator) Generate(_ context.Context, root string, _ sbom.Options) (*sbom.Result, error) {
	lockPath := filepath.Join(root, "Gemfile.lock")
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, fmt.Errorf("gem: read Gemfile.lock: %w (run bundle install first)", err)
	}
	lock := parseGemLock(string(data))

	mainName, mainVersion := gemspecIdentity(root)
	if mainName == "" && lock.HasLocalMain {
		mainName = lock.LocalMain
		mainVersion = lock.LocalVer
	}
	if mainName == "" {
		mainName = filepath.Base(root)
	}
	if mainVersion == "" {
		mainVersion = "0.0.0"
	}
	main := sbom.NewComponent(model.EcosystemRubyGems, mainName, mainVersion)
	main.Main = true

	components := make([]model.Component, 0, len(lock.Specs))
	refs := make(map[string]string)
	for _, key := range lock.Order {
		spec := lock.Specs[key]
		if spec.Local || (spec.Name == mainName && spec.Version == mainVersion) {
			refs[spec.Name] = main.BOMRef
			continue
		}
		component := sbom.NewComponent(model.EcosystemRubyGems, spec.Name, spec.Version)
		component.Scope = model.ScopeRequired
		component.Direct = lock.Direct[spec.Name]
		if checksum := lock.Checksums[spec.Name+"@"+spec.Version]; checksum != "" {
			component.Hashes = append(component.Hashes, model.Hash{Algorithm: "SHA-256", Value: checksum})
		}
		refs[spec.Name] = component.BOMRef
		components = append(components, component)
	}

	edges := make([]model.Edge, 0)
	for name := range lock.Direct {
		edges = sbom.AddEdge(edges, main.BOMRef, refs[name])
	}
	for _, key := range lock.Order {
		spec := lock.Specs[key]
		from := refs[spec.Name]
		if from == "" {
			continue
		}
		for _, dependency := range spec.Dependencies {
			edges = sbom.AddEdge(edges, from, refs[dependency])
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
		Path: lockPath,
		Tool: "gem-manifest",
	}, nil
}

func parseGemLock(value string) *gemLock {
	result := &gemLock{
		Specs:     make(map[string]*gemSpec),
		Direct:    make(map[string]bool),
		Checksums: make(map[string]string),
	}
	section := ""
	current := (*gemSpec)(nil)
	remote := ""
	for _, raw := range strings.Split(value, "\n") {
		line := strings.TrimRight(raw, "\r")
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			section = strings.TrimSpace(line)
			remote = ""
			current = nil
			continue
		}
		switch section {
		case "GEM", "GIT", "PATH":
			if match := remotePattern.FindStringSubmatch(line); match != nil {
				remote = strings.TrimSpace(match[1])
				continue
			}
			if strings.TrimSpace(line) == "specs:" {
				continue
			}
			if match := specPattern.FindStringSubmatch(line); match != nil {
				spec := &gemSpec{Name: match[1], Version: match[2]}
				if section == "PATH" && (remote == "." || remote == "./") {
					spec.Local = true
					if !result.HasLocalMain {
						result.HasLocalMain = true
						result.LocalMain = spec.Name
						result.LocalVer = spec.Version
					}
				}
				key := spec.Name + "@" + spec.Version
				if existing, ok := result.Specs[key]; ok {
					current = existing
				} else {
					result.Specs[key] = spec
					result.Order = append(result.Order, key)
					current = spec
				}
				continue
			}
			if current != nil {
				if match := dependencyPattern.FindStringSubmatch(line); match != nil {
					current.Dependencies = append(current.Dependencies, match[1])
				}
			}
		case "DEPENDENCIES":
			if match := directPattern.FindStringSubmatch(line); match != nil {
				name := strings.TrimSuffix(match[1], "!")
				result.Direct[name] = true
			}
		case "CHECKSUMS":
			if match := checksumPattern.FindStringSubmatch(line); match != nil {
				result.Checksums[match[1]+"@"+match[2]] = match[3]
			}
		}
	}
	return result
}

func gemspecIdentity(root string) (string, string) {
	matches, _ := filepath.Glob(filepath.Join(root, "*.gemspec"))
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		name := ""
		if match := namePattern.FindStringSubmatch(string(data)); match != nil {
			name = match[1]
		}
		version := ""
		if match := versionPattern.FindStringSubmatch(string(data)); match != nil {
			if match[1] != "" {
				version = match[1]
			} else if len(match) > 2 {
				version = match[2]
			}
		}
		if name != "" {
			return name, version
		}
	}
	return "", ""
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
