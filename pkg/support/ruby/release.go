package ruby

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

const rubygemsAPI = "https://rubygems.org/api/v1/versions"

// ListReleases implements support.ReleaseSource.
func (s *Support) ListReleases(ctx context.Context, component model.Component) ([]model.Release, error) {
	if strings.TrimSpace(component.Module) == "" {
		return nil, fmt.Errorf("ruby releases: empty gem name")
	}
	name := url.PathEscape(component.Module)
	var response []struct {
		Number     string `json:"number"`
		CreatedAt  string `json:"created_at"`
		Prerelease bool   `json:"prerelease"`
	}
	endpoint := rubygemsAPI + "/" + name + ".json"
	if err := s.fetcher.GetJSON(ctx, endpoint, &response, time.Hour, "releases", "gem", name+".json"); err != nil {
		return nil, err
	}
	releases := make([]model.Release, 0, len(response))
	seen := make(map[string]bool)
	for _, entry := range response {
		version := strings.TrimSpace(entry.Number)
		if version == "" || seen[version] {
			continue
		}
		seen[version] = true
		releases = append(releases, model.Release{
			Module:     component.Module,
			Version:    version,
			Time:       entry.CreatedAt,
			Prerelease: entry.Prerelease || release.Prerelease(model.EcosystemRubyGems, version),
		})
	}
	sort.Slice(releases, func(i, j int) bool {
		return release.Compare(model.EcosystemRubyGems, releases[i].Version, releases[j].Version) < 0
	})
	return releases, nil
}
