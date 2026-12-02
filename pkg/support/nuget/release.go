package nuget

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

const nugetFlatContainer = "https://api.nuget.org/v3-flatcontainer"

// ListReleases implements support.ReleaseSource.
func (s *Support) ListReleases(ctx context.Context, component model.Component) ([]model.Release, error) {
	if strings.TrimSpace(component.Module) == "" {
		return nil, fmt.Errorf("nuget releases: empty package name")
	}
	name := strings.ToLower(component.Module)
	escaped := url.PathEscape(name)
	var response struct {
		Versions []string `json:"versions"`
	}
	endpoint := nugetFlatContainer + "/" + escaped + "/index.json"
	if err := s.fetcher.GetJSON(ctx, endpoint, &response, time.Hour, "releases", "nuget", escaped+".json"); err != nil {
		return nil, err
	}
	releases := make([]model.Release, 0, len(response.Versions))
	seen := make(map[string]bool)
	for _, version := range response.Versions {
		version = strings.TrimSpace(version)
		if version == "" || seen[version] {
			continue
		}
		seen[version] = true
		releases = append(releases, model.Release{
			Module:     component.Module,
			Version:    version,
			Prerelease: release.Prerelease(model.EcosystemNuGet, version),
		})
	}
	sort.Slice(releases, func(i, j int) bool {
		return release.Compare(model.EcosystemNuGet, releases[i].Version, releases[j].Version) < 0
	})
	return releases, nil
}
