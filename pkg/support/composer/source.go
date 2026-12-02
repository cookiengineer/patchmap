package composer

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// FetchSource implements support.SourceFetcher.
func (s *Support) FetchSource(ctx context.Context, value model.Release) (*model.Source, error) {
	if value.Module == "" || value.Version == "" {
		return nil, fmt.Errorf("composer source: package name and version are required")
	}
	segments := strings.Split(value.Module, "/")
	for index, segment := range segments {
		segments[index] = url.PathEscape(segment)
	}
	name := strings.Join(segments, "/")
	version := url.PathEscape(value.Version)
	dest, err := s.cache.Path("modules", "composer", strings.ReplaceAll(name, "/", "_"), version, "extracted")
	if err != nil {
		return nil, err
	}
	unlock := s.cache.Lock(dest)
	defer unlock()
	if entries, err := os.ReadDir(dest); err == nil && len(entries) > 0 {
		return &model.Source{
			Component: sbom.NewComponent(model.EcosystemComposer, value.Module, value.Version),
			Dir:       sbom.SingleRoot(dest),
		}, nil
	}

	entries, err := s.packageVersions(ctx, value.Module)
	if err != nil {
		return nil, err
	}
	found := false
	distURL := ""
	distType := ""
	for _, entry := range entries {
		if entry.Version != value.Version {
			continue
		}
		found = true
		if entry.Dist != nil {
			distURL = entry.Dist.URL
			distType = strings.ToLower(entry.Dist.Type)
		}
		break
	}
	if !found {
		return nil, fmt.Errorf("composer source: %s@%s not found on Packagist", value.Module, value.Version)
	}
	if distURL == "" {
		return nil, fmt.Errorf("composer source: %s@%s has no distribution archive", value.Module, value.Version)
	}
	if distType != "" && distType != "zip" {
		return nil, fmt.Errorf("composer source: unsupported distribution type %q", distType)
	}
	data, err := s.fetcher.Get(ctx, distURL, 0, "sources", "composer", strings.ReplaceAll(name, "/", "_"), version+".zip")
	if err != nil {
		return nil, err
	}
	root, err := sbom.ExtractZipBytes(data, dest)
	if err != nil {
		_ = os.RemoveAll(dest)
		return nil, fmt.Errorf("composer source %s@%s: %w", value.Module, value.Version, err)
	}
	return &model.Source{
		Component: sbom.NewComponent(model.EcosystemComposer, value.Module, value.Version),
		Dir:       root,
	}, nil
}
