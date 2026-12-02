package composer

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/cookiengineer/patchmap/internal/release"
	"github.com/cookiengineer/patchmap/pkg/model"
)

const packagistAPI = "https://repo.packagist.org/p2"

type packagistPackage struct {
	Version string `json:"version"`
	Dist    *struct {
		Type   string `json:"type"`
		URL    string `json:"url"`
		Shasum string `json:"shasum"`
	} `json:"dist"`
	Source *struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"source"`
}

type packagistResponse struct {
	Packages map[string][]packagistPackage `json:"packages"`
}

// ListReleases implements support.ReleaseSource.
func (s *Support) ListReleases(ctx context.Context, component model.Component) ([]model.Release, error) {
	entries, err := s.packageVersions(ctx, component.Module)
	if err != nil {
		return nil, err
	}
	releases := make([]model.Release, 0, len(entries))
	seen := make(map[string]bool)
	for _, entry := range entries {
		version := strings.TrimSpace(entry.Version)
		if version == "" || strings.HasPrefix(strings.ToLower(version), "dev-") || seen[version] {
			continue
		}
		seen[version] = true
		releases = append(releases, model.Release{
			Module:     component.Module,
			Version:    version,
			Prerelease: release.Prerelease(model.EcosystemComposer, version),
		})
	}
	sort.Slice(releases, func(i, j int) bool {
		return release.Compare(model.EcosystemComposer, releases[i].Version, releases[j].Version) < 0
	})
	return releases, nil
}

func (s *Support) packageVersions(ctx context.Context, name string) ([]packagistPackage, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("composer releases: empty package name")
	}
	segments := strings.Split(name, "/")
	for index, segment := range segments {
		segments[index] = url.PathEscape(segment)
	}
	escaped := strings.Join(segments, "/")
	var response packagistResponse
	endpoint := packagistAPI + "/" + escaped + ".json"
	if err := s.fetcher.GetJSON(ctx, endpoint, &response, time.Hour, "releases", "composer", escaped+".json"); err != nil {
		return nil, err
	}
	if entries, ok := response.Packages[name]; ok {
		return entries, nil
	}
	for key, entries := range response.Packages {
		if strings.EqualFold(key, name) {
			return entries, nil
		}
	}
	return nil, nil
}
