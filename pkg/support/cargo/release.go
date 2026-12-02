package cargo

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

const cratesAPI = "https://crates.io/api/v1/crates"

type cratesVersions struct {
	Versions []struct {
		Number    string `json:"num"`
		CreatedAt string `json:"created_at"`
		Yanked    bool   `json:"yanked"`
	} `json:"versions"`
}

// ListReleases implements support.ReleaseSource.
func (s *Support) ListReleases(ctx context.Context, component model.Component) ([]model.Release, error) {
	if strings.TrimSpace(component.Module) == "" {
		return nil, fmt.Errorf("cargo releases: empty crate name")
	}
	name := url.PathEscape(component.Module)
	var response cratesVersions
	endpoint := cratesAPI + "/" + name + "/versions?per_page=100"
	if err := s.fetcher.GetJSON(ctx, endpoint, &response, time.Hour, "releases", "cargo", name+".json"); err != nil {
		return nil, err
	}
	releases := make([]model.Release, 0, len(response.Versions))
	seen := make(map[string]bool)
	for _, version := range response.Versions {
		number := strings.TrimSpace(version.Number)
		if number == "" || seen[number] {
			continue
		}
		seen[number] = true
		releases = append(releases, model.Release{
			Module:     component.Module,
			Version:    number,
			Time:       version.CreatedAt,
			Retracted:  version.Yanked,
			Prerelease: release.Prerelease(model.EcosystemCargo, number),
		})
	}
	sort.Slice(releases, func(i, j int) bool {
		return release.Compare(model.EcosystemCargo, releases[i].Version, releases[j].Version) < 0
	})
	return releases, nil
}
