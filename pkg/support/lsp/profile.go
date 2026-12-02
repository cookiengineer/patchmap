package lsp

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Profile describes one language-server integration.
type Profile struct {
	Name         string          `json:"name"`
	Aliases      []string        `json:"aliases,omitempty"`
	Ecosystem    model.Ecosystem `json:"ecosystem"`
	LanguageID   string          `json:"language_id"`
	Extensions   []string        `json:"extensions"`
	RootMarkers  []string        `json:"root_markers"`
	Command      string          `json:"command"`
	Args         []string        `json:"args,omitempty"`
	Env          []string        `json:"env,omitempty"`
	InitOptions  json.RawMessage `json:"init_options,omitempty"`
	Experimental bool            `json:"experimental,omitempty"`
}

// Detect reports whether the profile's root markers are present. Markers may
// be globs, which is required for platforms such as .NET and Ruby.
func (p Profile) Detect(root string) bool {
	for _, marker := range p.RootMarkers {
		if strings.ContainsAny(marker, "*?[") {
			if matches, _ := filepath.Glob(filepath.Join(root, marker)); len(matches) > 0 {
				return true
			}
			continue
		}
		if _, err := os.Stat(filepath.Join(root, marker)); err == nil {
			return true
		}
	}
	if p.Name == "typescript" {
		if matches, _ := filepath.Glob(filepath.Join(root, "*.ts")); len(matches) > 0 {
			return true
		}
		if matches, _ := filepath.Glob(filepath.Join(root, "*.tsx")); len(matches) > 0 {
			return true
		}
	}
	return false
}

// SupportsFile reports whether a file extension belongs to the profile.
func (p Profile) SupportsFile(path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	for _, candidate := range p.Extensions {
		if strings.EqualFold(candidate, extension) {
			return true
		}
	}
	return false
}

// Available reports whether the language server executable is on PATH.
func (p Profile) Available() bool {
	if strings.ContainsRune(p.Command, os.PathSeparator) {
		info, err := os.Stat(p.Command)
		return err == nil && !info.IsDir()
	}
	_, err := exec.LookPath(p.Command)
	return err == nil
}

// PackagePath maps a source file to the package identity used in symbol keys.
func (p Profile) PackagePath(module, relativeFile string) string {
	if module == "" {
		module = filepath.Base(filepath.Dir(relativeFile))
	}
	switch p.Ecosystem {
	case model.EcosystemGo:
		dir := filepath.ToSlash(filepath.Dir(relativeFile))
		if dir == "." {
			return module
		}
		return strings.TrimRight(module, "/") + "/" + dir
	case model.EcosystemCargo, model.EcosystemComposer, model.EcosystemNuGet, model.EcosystemRubyGems:
		dir := filepath.ToSlash(filepath.Dir(relativeFile))
		if dir == "." {
			return module
		}
		return strings.TrimRight(module, "/") + "/" + dir
	default:
		return module
	}
}

// BuiltinProfiles returns the supported language profiles.
func BuiltinProfiles() []Profile {
	return []Profile{
		{
			Name:        "go",
			Ecosystem:   model.EcosystemGo,
			LanguageID:  "go",
			Extensions:  []string{".go"},
			RootMarkers: []string{"go.mod"},
			Command:     "gopls",
			Args:        []string{"serve"},
		},
		{
			Name:         "java",
			Ecosystem:    model.EcosystemJava,
			LanguageID:   "java",
			Extensions:   []string{".java"},
			RootMarkers:  []string{"pom.xml", "build.gradle", "build.gradle.kts"},
			Command:      "jdtls",
			Experimental: true,
		},
		{
			Name:        "javascript",
			Ecosystem:   model.EcosystemNPM,
			LanguageID:  "javascript",
			Extensions:  []string{".js", ".jsx", ".mjs", ".cjs"},
			RootMarkers: []string{"package.json", "jsconfig.json"},
			Command:     "typescript-language-server",
			Args:        []string{"--stdio"},
		},
		{
			Name:        "typescript",
			Ecosystem:   model.EcosystemNPM,
			LanguageID:  "typescript",
			Extensions:  []string{".ts", ".tsx", ".mts", ".cts"},
			RootMarkers: []string{"tsconfig.json"},
			Command:     "typescript-language-server",
			Args:        []string{"--stdio"},
		},
		{
			Name:        "python",
			Ecosystem:   model.EcosystemPyPI,
			LanguageID:  "python",
			Extensions:  []string{".py", ".pyi"},
			RootMarkers: []string{"pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile"},
			Command:     "pyright-langserver",
			Args:        []string{"--stdio"},
		},
		{
			Name:        "rust",
			Aliases:     []string{"cargo"},
			Ecosystem:   model.EcosystemCargo,
			LanguageID:  "rust",
			Extensions:  []string{".rs"},
			RootMarkers: []string{"Cargo.toml", "rust-project.json"},
			Command:     "rust-analyzer",
		},
		{
			Name:         "csharp",
			Aliases:      []string{"dotnet", "nuget"},
			Ecosystem:    model.EcosystemNuGet,
			LanguageID:   "csharp",
			Extensions:   []string{".cs"},
			RootMarkers:  []string{"*.sln", "*.slnf", "*.csproj", "*.fsproj", "global.json", "Directory.Build.props"},
			Command:      "csharp-ls",
			Experimental: true,
		},
		{
			Name:         "php",
			Aliases:      []string{"composer"},
			Ecosystem:    model.EcosystemComposer,
			LanguageID:   "php",
			Extensions:   []string{".php"},
			RootMarkers:  []string{"composer.json"},
			Command:      "intelephense",
			Args:         []string{"--stdio"},
			Experimental: true,
		},
		{
			Name:         "ruby",
			Aliases:      []string{"gem", "rubygems"},
			Ecosystem:    model.EcosystemRubyGems,
			LanguageID:   "ruby",
			Extensions:   []string{".rb"},
			RootMarkers:  []string{"Gemfile", "*.gemspec", ".ruby-version"},
			Command:      "ruby-lsp",
			Experimental: true,
		},
	}
}

// ProfileByName returns a built-in profile by name.
func ProfileByName(name string) (Profile, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, profile := range BuiltinProfiles() {
		if strings.EqualFold(profile.Name, name) {
			return profile, true
		}
		for _, alias := range profile.Aliases {
			if strings.EqualFold(alias, name) {
				return profile, true
			}
		}
	}
	return Profile{}, false
}

// DetectProfiles returns profiles whose root markers match the directory.
func DetectProfiles(root string) []Profile {
	profiles := make([]Profile, 0)
	for _, profile := range BuiltinProfiles() {
		if profile.Detect(root) {
			profiles = append(profiles, profile)
		}
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Name < profiles[j].Name })
	return profiles
}

// ModuleName guesses the module/package identity for a source tree.
func ModuleName(root string, profile Profile) string {
	cleanRoot := root
	if absolute, err := filepath.Abs(root); err == nil {
		cleanRoot = absolute
	}
	switch profile.Name {
	case "java":
		if name := mavenModuleName(cleanRoot); name != "" {
			return name
		}
		if name := gradleModuleName(cleanRoot); name != "" {
			return name
		}
	case "go":
		data, err := os.ReadFile(filepath.Join(root, "go.mod"))
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "module ") {
					return strings.TrimSpace(strings.TrimPrefix(line, "module "))
				}
			}
		}
	case "javascript", "typescript":
		data, err := os.ReadFile(filepath.Join(root, "package.json"))
		if err == nil {
			var pkg struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(data, &pkg) == nil && pkg.Name != "" {
				return pkg.Name
			}
		}
	case "python":
		if data, err := os.ReadFile(filepath.Join(root, "pyproject.toml")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "name") {
					if _, value, ok := strings.Cut(line, "="); ok {
						value = strings.TrimSpace(value)
						value = strings.Trim(value, `"'`)
						if value != "" {
							return value
						}
					}
				}
			}
		}
	case "rust":
		if name := cargoModuleName(cleanRoot); name != "" {
			return name
		}
	case "csharp":
		if name := csprojModuleName(cleanRoot); name != "" {
			return name
		}
	case "php":
		if name := composerModuleName(cleanRoot); name != "" {
			return name
		}
	case "ruby":
		if name := gemspecModuleName(cleanRoot); name != "" {
			return name
		}
	}
	return filepath.Base(filepath.Clean(cleanRoot))
}

func cargoModuleName(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "Cargo.toml"))
	if err != nil {
		return ""
	}
	inPackage := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inPackage = line == "[package]"
			continue
		}
		if inPackage && strings.HasPrefix(line, "name") {
			if _, value, ok := strings.Cut(line, "="); ok {
				return strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
	}
	return ""
}

func csprojModuleName(root string) string {
	for _, pattern := range []string{"*.csproj", "*.fsproj", "*.vbproj"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		if len(matches) == 0 {
			continue
		}
		sort.Strings(matches)
		data, err := os.ReadFile(matches[0])
		if err != nil {
			continue
		}
		var project struct {
			PropertyGroups []struct {
				AssemblyName string `xml:"AssemblyName"`
				PackageID    string `xml:"PackageId"`
			} `xml:"PropertyGroup"`
		}
		if xml.Unmarshal(data, &project) == nil {
			for _, group := range project.PropertyGroups {
				if group.PackageID != "" {
					return strings.TrimSpace(group.PackageID)
				}
			}
			for _, group := range project.PropertyGroups {
				if group.AssemblyName != "" {
					return strings.TrimSpace(group.AssemblyName)
				}
			}
		}
		return strings.TrimSuffix(filepath.Base(matches[0]), filepath.Ext(matches[0]))
	}
	return ""
}

func composerModuleName(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "composer.json"))
	if err != nil {
		return ""
	}
	var manifest struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(data, &manifest) == nil {
		return manifest.Name
	}
	return ""
}

func gemspecModuleName(root string) string {
	matches, _ := filepath.Glob(filepath.Join(root, "*.gemspec"))
	pattern := regexp.MustCompile(`(?:spec|s)\.name\s*=\s*["']([^"']+)["']`)
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if match := pattern.FindStringSubmatch(string(data)); match != nil {
			return match[1]
		}
	}
	return ""
}

func mavenModuleName(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "pom.xml"))
	if err != nil {
		return ""
	}
	var pom struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Parent     struct {
			GroupID string `xml:"groupId"`
		} `xml:"parent"`
	}
	if xml.Unmarshal(data, &pom) != nil {
		return ""
	}
	group := pom.GroupID
	if group == "" {
		group = pom.Parent.GroupID
	}
	if group == "" || pom.ArtifactID == "" {
		return ""
	}
	return group + ":" + pom.ArtifactID
}

func gradleModuleName(root string) string {
	settings, _ := os.ReadFile(filepath.Join(root, "settings.gradle"))
	if len(settings) == 0 {
		settings, _ = os.ReadFile(filepath.Join(root, "settings.gradle.kts"))
	}
	name := ""
	for _, line := range strings.Split(string(settings), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "rootProject.name") {
			if _, value, ok := strings.Cut(line, "="); ok {
				name = strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
	}
	group := ""
	build, _ := os.ReadFile(filepath.Join(root, "build.gradle"))
	if len(build) == 0 {
		build, _ = os.ReadFile(filepath.Join(root, "build.gradle.kts"))
	}
	for _, line := range strings.Split(string(build), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "group") {
			if _, value, ok := strings.Cut(line, "="); ok {
				group = strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
	}
	if group != "" && name != "" {
		return group + ":" + name
	}
	if name != "" {
		return name
	}
	return ""
}
