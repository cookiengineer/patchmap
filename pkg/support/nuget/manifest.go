package nuget

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// ManifestGenerator creates a NuGet SBOM from packages.lock.json or project files.
type ManifestGenerator struct{}

// NewManifest creates a read-only NuGet manifest generator.
func NewManifest() *ManifestGenerator { return &ManifestGenerator{} }

// Name implements sbom.Generator.
func (g *ManifestGenerator) Name() string { return "nuget" }

// Detect implements sbom.Generator.
func (g *ManifestGenerator) Detect(_ context.Context, root string) (bool, error) {
	if ok, err := fileExists(filepath.Join(root, "packages.lock.json")); err != nil {
		return false, err
	} else if ok {
		return true, nil
	}
	for _, pattern := range []string{"*.sln", "*.slnf", "*.csproj", "*.fsproj", "*.vbproj", "*.xsproj"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		if len(matches) > 0 {
			return true, nil
		}
	}
	return false, nil
}

type projectFile struct {
	PropertyGroups []struct {
		AssemblyName string `xml:"AssemblyName"`
		PackageID    string `xml:"PackageId"`
		Version      string `xml:"Version"`
		VersionPref  string `xml:"VersionPrefix"`
	} `xml:"PropertyGroup"`
	ItemGroups []struct {
		PackageReferences []struct {
			Include         string `xml:"Include,attr"`
			Version         string `xml:"Version,attr"`
			VersionOverride string `xml:"VersionOverride,attr"`
		} `xml:"PackageReference"`
	} `xml:"ItemGroup"`
}

type nugetLock struct {
	Version      int                                      `json:"version"`
	Dependencies map[string]map[string]nugetLockedPackage `json:"dependencies"`
}

type nugetLockedPackage struct {
	Type         string            `json:"type"`
	Resolved     string            `json:"resolved"`
	ContentHash  string            `json:"contentHash"`
	Dependencies map[string]string `json:"dependencies"`
}

// Generate implements sbom.Generator.
func (g *ManifestGenerator) Generate(_ context.Context, root string, _ sbom.Options) (*sbom.Result, error) {
	lockPath := filepath.Join(root, "packages.lock.json")
	projectPath, project, projectErr := findProject(root)
	if projectErr != nil {
		if _, statErr := os.Stat(lockPath); statErr != nil {
			return nil, projectErr
		}
		projectPath = lockPath
	}
	mainName := projectName(project)
	if mainName == "" && projectErr == nil {
		mainName = strings.TrimSuffix(filepath.Base(projectPath), filepath.Ext(projectPath))
	}
	if mainName == "" {
		mainName = filepath.Base(root)
	}
	mainVersion := projectVersion(project)
	if mainVersion == "" {
		mainVersion = "0.0.0"
	}
	main := sbom.NewComponent(model.EcosystemNuGet, mainName, mainVersion)
	main.Main = true

	result := &sbom.Result{Path: projectPath, Tool: "nuget-manifest"}
	var components []model.Component
	var edges []model.Edge

	if data, readErr := os.ReadFile(lockPath); readErr == nil {
		var lock nugetLock
		if err := json.Unmarshal(data, &lock); err != nil {
			return nil, fmt.Errorf("nuget: parse packages.lock.json: %w", err)
		}
		components, edges = componentsFromLock(lock)
		result.Path = lockPath
	} else {
		components = componentsFromProject(project)
		result.Warnings = append(result.Warnings, "packages.lock.json not found; only direct PackageReference entries are included")
	}

	for index := range components {
		if components[index].Direct {
			edges = sbom.AddEdge(edges, main.BOMRef, components[index].BOMRef)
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
		Path:     result.Path,
		Tool:     result.Tool,
		Warnings: result.Warnings,
	}, nil
}

func componentsFromLock(lock nugetLock) ([]model.Component, []model.Edge) {
	type aggregate struct {
		packageValue nugetLockedPackage
		direct       bool
	}
	byName := make(map[string]aggregate)
	for _, framework := range lock.Dependencies {
		for name, entry := range framework {
			current, ok := byName[name]
			if !ok {
				current.packageValue = entry
			}
			if strings.EqualFold(entry.Type, "Direct") {
				current.direct = true
			}
			if current.packageValue.Resolved == "" {
				current.packageValue.Resolved = entry.Resolved
			}
			if current.packageValue.ContentHash == "" {
				current.packageValue.ContentHash = entry.ContentHash
			}
			if len(current.packageValue.Dependencies) == 0 {
				current.packageValue.Dependencies = entry.Dependencies
			}
			byName[name] = current
		}
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)

	components := make([]model.Component, 0, len(names))
	refs := make(map[string]string)
	for _, name := range names {
		entry := byName[name].packageValue
		if entry.Resolved == "" {
			continue
		}
		component := sbom.NewComponent(model.EcosystemNuGet, name, entry.Resolved)
		component.Scope = model.ScopeRequired
		component.Direct = byName[name].direct
		if hash, ok := decodeNuGetHash(entry.ContentHash); ok {
			component.Hashes = append(component.Hashes, model.Hash{Algorithm: "SHA-512", Value: hash})
		}
		refs[strings.ToLower(name)] = component.BOMRef
		components = append(components, component)
	}

	edges := make([]model.Edge, 0)
	for _, name := range names {
		entry := byName[name].packageValue
		from := refs[strings.ToLower(name)]
		if from == "" {
			continue
		}
		for dependency := range entry.Dependencies {
			edges = sbom.AddEdge(edges, from, refs[strings.ToLower(dependency)])
		}
	}
	return components, edges
}

func componentsFromProject(project projectFile) []model.Component {
	seen := make(map[string]bool)
	components := make([]model.Component, 0)
	for _, group := range project.ItemGroups {
		for _, reference := range group.PackageReferences {
			name := strings.TrimSpace(reference.Include)
			version := strings.TrimSpace(reference.VersionOverride)
			if version == "" {
				version = strings.TrimSpace(reference.Version)
			}
			version = declaredVersion(version)
			if name == "" || version == "" {
				continue
			}
			key := strings.ToLower(name)
			if seen[key] {
				continue
			}
			seen[key] = true
			component := sbom.NewComponent(model.EcosystemNuGet, name, version)
			component.Scope = model.ScopeRequired
			component.Direct = true
			components = append(components, component)
		}
	}
	return components
}

func declaredVersion(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return ""
	}
	if strings.HasPrefix(value, "[") || strings.HasPrefix(value, "(") {
		inner := strings.Trim(value, "[]() ")
		parts := strings.Split(inner, ",")
		if len(parts) > 0 {
			value = strings.TrimSpace(parts[0])
		}
	}
	if value == "" || value == "*" {
		return ""
	}
	return value
}

func findProject(root string) (string, projectFile, error) {
	for _, pattern := range []string{"*.csproj", "*.fsproj", "*.vbproj", "*.xsproj"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		if len(matches) == 0 {
			continue
		}
		sort.Strings(matches)
		data, err := os.ReadFile(matches[0])
		if err != nil {
			return "", projectFile{}, err
		}
		var project projectFile
		if err := xml.Unmarshal(data, &project); err != nil {
			return "", projectFile{}, fmt.Errorf("nuget: parse %s: %w", filepath.Base(matches[0]), err)
		}
		return matches[0], project, nil
	}
	return "", projectFile{}, fmt.Errorf("nuget: no project file found")
}

func projectName(project projectFile) string {
	for _, group := range project.PropertyGroups {
		if value := strings.TrimSpace(group.PackageID); value != "" {
			return value
		}
	}
	for _, group := range project.PropertyGroups {
		if value := strings.TrimSpace(group.AssemblyName); value != "" {
			return value
		}
	}
	return ""
}

func projectVersion(project projectFile) string {
	for _, group := range project.PropertyGroups {
		if value := strings.TrimSpace(group.Version); value != "" {
			return value
		}
	}
	for _, group := range project.PropertyGroups {
		if value := strings.TrimSpace(group.VersionPref); value != "" {
			return value
		}
	}
	return ""
}

func decodeNuGetHash(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(value)
	}
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(decoded), true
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
