package golang

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// ListReleases implements support.ReleaseSource.
func (s *Support) ListReleases(ctx context.Context, component model.Component) ([]model.Release, error) {
	if s.proxy == nil {
		return nil, fmt.Errorf("go releases: proxy client is not configured")
	}
	releases, err := s.proxy.ListReleases(ctx, component.Module)
	if err != nil {
		return nil, err
	}
	if len(releases) == 0 {
		return releases, nil
	}
	return s.applyRetractions(ctx, component.Module, releases)
}

func (s *Support) applyRetractions(ctx context.Context, modulePath string, releases []model.Release) ([]model.Release, error) {
	latest := releases[len(releases)-1]
	data, err := s.proxy.Mod(ctx, modulePath, latest.Version)
	if err != nil {
		// Retraction data is an enhancement, not a reason to fail release listing.
		return releases, nil
	}
	file, err := modfile.ParseLax("go.mod", data, nil)
	if err != nil {
		return releases, nil
	}
	for index := range releases {
		for _, retract := range file.Retract {
			low := retract.Low
			high := retract.High
			if high == "" {
				high = low
			}
			if semver.Compare(releases[index].Version, low) >= 0 && semver.Compare(releases[index].Version, high) <= 0 {
				releases[index].Retracted = true
				break
			}
		}
	}
	return releases, nil
}

// FetchSource implements support.SourceFetcher.
func (s *Support) FetchSource(ctx context.Context, release model.Release) (*model.Source, error) {
	if s.proxy == nil {
		return nil, fmt.Errorf("go source: proxy client is not configured")
	}
	if err := module.CheckPath(release.Module); err != nil {
		return nil, err
	}
	if !semver.IsValid(release.Version) {
		return nil, fmt.Errorf("invalid module version %q", release.Version)
	}
	zipPath, err := s.proxy.Zip(ctx, release.Module, release.Version)
	if err != nil {
		return nil, err
	}
	escapedModule, err := module.EscapePath(release.Module)
	if err != nil {
		return nil, err
	}
	escapedVersion, err := module.EscapeVersion(release.Version)
	if err != nil {
		return nil, err
	}
	destParts := []string{"modules", escapedModule, "@v", escapedVersion, "extracted"}
	dest, err := s.cache.Path(destParts...)
	if err != nil {
		return nil, err
	}

	unlock := s.cache.Lock(dest)
	defer unlock()
	if entries, err := os.ReadDir(dest); err == nil && len(entries) > 0 {
		return s.sourceResult(release, dest, zipPath)
	}
	if err := os.RemoveAll(dest); err != nil {
		return nil, err
	}
	if err := modzip.Unzip(dest, module.Version{Path: release.Module, Version: release.Version}, zipPath); err != nil {
		_ = os.RemoveAll(dest)
		return nil, fmt.Errorf("extract %s: %w", release.Module+"@"+release.Version, err)
	}
	return s.sourceResult(release, dest, zipPath)
}

func (s *Support) sourceResult(release model.Release, dir, zipPath string) (*model.Source, error) {
	modPath := ""
	if s.cache != nil {
		escapedModule, _ := module.EscapePath(release.Module)
		escapedVersion, _ := module.EscapeVersion(release.Version)
		modPath, _ = s.cache.Path("modules", escapedModule, "@v", escapedVersion+".mod")
	}
	return &model.Source{
		Component: model.Component{
			Ecosystem: model.EcosystemGo,
			Module:    release.Module,
			Version:   release.Version,
		},
		Dir:     dir,
		ZipPath: zipPath,
		ModPath: modPath,
	}, nil
}

// VerifySourceHash checks an extracted source tree against a go.sum-style h1
// hash, or against the hex SHA-256 representation used in CycloneDX.
func VerifySourceHash(source *model.Source, expected string) error {
	if source == nil {
		return errors.New("nil source")
	}
	if expected == "" {
		return nil
	}
	expectedHex := expected
	if strings.HasPrefix(expected, "h1:") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(expected, "h1:"))
		if err != nil {
			return err
		}
		expectedHex = hex.EncodeToString(decoded)
	}
	actual, err := dirhash.HashDir(source.Dir, source.Component.Coordinates(), dirhash.Hash1)
	if err != nil {
		return err
	}
	actualHex := actual
	if strings.HasPrefix(actual, "h1:") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(actual, "h1:"))
		if err != nil {
			return err
		}
		actualHex = hex.EncodeToString(decoded)
	}
	if !strings.EqualFold(actualHex, expectedHex) {
		return fmt.Errorf("source hash mismatch: got %s, want %s", actualHex, expectedHex)
	}
	return nil
}

// SortReleases sorts releases ascending by semantic version.
func SortReleases(releases []model.Release) {
	sort.Slice(releases, func(i, j int) bool {
		return semver.Compare(releases[i].Version, releases[j].Version) < 0
	})
}
