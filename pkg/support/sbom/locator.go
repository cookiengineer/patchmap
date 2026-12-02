package sbom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Locator discovers existing CycloneDX documents in a project tree.
type Locator struct{}

// NewLocator creates a locator with patchmap's conventional naming rules.
func NewLocator() *Locator {
	return &Locator{}
}

// Locate returns valid SBOM candidates, preferring fresh and recent documents.
func (l *Locator) Locate(ctx context.Context, root string) ([]Candidate, error) {
	latestInput := latestInputModTime(root)
	candidates := make([]Candidate, 0)
	seen := make(map[string]bool)

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && skipDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !looksLikeBOM(entry.Name()) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		sbom, format, err := ReadBOM(path)
		if err != nil {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		hash := hex.EncodeToString(sum[:])
		if seen[hash] {
			return nil
		}
		seen[hash] = true

		candidate := Candidate{
			Path:     path,
			Format:   format,
			Tool:     toolFromPath(path),
			Modified: info.ModTime(),
			Hash:     hash,
			BOM:      sbom,
			Main:     sbom.Main,
		}
		candidate.Fresh = latestInput.IsZero() || !info.ModTime().Before(latestInput.Add(-time.Second))
		if !candidate.Fresh {
			candidate.Warning = "older than project manifest/lockfile"
		}
		if candidate.Main == nil {
			candidate.Warning = "BOM has no main component"
		}
		candidates = append(candidates, candidate)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Fresh != candidates[j].Fresh {
			return candidates[i].Fresh
		}
		if !candidates[i].Modified.Equal(candidates[j].Modified) {
			return candidates[i].Modified.After(candidates[j].Modified)
		}
		return candidates[i].Path < candidates[j].Path
	})
	return candidates, nil
}

func looksLikeBOM(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "bom.json", "bom.xml", "sbom.json", "sbom.xml", "cyclonedx.json", "cyclonedx.xml":
		return true
	}
	return strings.HasSuffix(lower, ".cdx.json") ||
		strings.HasSuffix(lower, ".cdx.xml") ||
		strings.HasSuffix(lower, "-cyclonedx.json") ||
		strings.HasSuffix(lower, "-cyclonedx.xml")
}

func skipDirectory(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "vendor", "testdata", ".venv", "venv", "env",
		".tox", ".mypy_cache", ".pytest_cache", ".gradle", ".idea", ".vscode",
		"site-packages", "__pycache__", "bower_components":
		return true
	default:
		return false
	}
}

func latestInputModTime(root string) time.Time {
	var latest time.Time
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			if path != root && skipDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isBuildInput(entry.Name()) {
			return nil
		}
		if info, err := entry.Info(); err == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
		return nil
	})
	return latest
}

func isBuildInput(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
		"gradle.properties", "package.json", "package-lock.json", "npm-shrinkwrap.json",
		"pnpm-lock.yaml", "yarn.lock", "pyproject.toml", "poetry.lock", "pipfile",
		"pipfile.lock", "go.mod", "go.sum", "cargo.toml", "cargo.lock",
		"composer.json", "composer.lock", "gemfile", "gemfile.lock", "packages.lock.json":
		return true
	}
	if strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt") {
		return true
	}
	return strings.HasSuffix(lower, ".csproj") || strings.HasSuffix(lower, ".sln") || strings.HasSuffix(lower, ".fsproj")
}

func toolFromPath(path string) string {
	lower := filepath.ToSlash(strings.ToLower(path))
	switch {
	case strings.Contains(lower, "/target/"):
		return "maven"
	case strings.Contains(lower, "/build/reports/cyclonedx"):
		return "gradle"
	case strings.Contains(lower, "node_modules") || strings.Contains(lower, "package-lock"):
		return "npm"
	default:
		return ""
	}
}
