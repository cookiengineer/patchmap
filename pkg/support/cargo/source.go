package cargo

import (
	"context"
	"fmt"
	"net/url"
	"os"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// FetchSource implements support.SourceFetcher.
func (s *Support) FetchSource(ctx context.Context, value model.Release) (*model.Source, error) {
	if value.Module == "" || value.Version == "" {
		return nil, fmt.Errorf("cargo source: crate name and version are required")
	}
	name := url.PathEscape(value.Module)
	version := url.PathEscape(value.Version)
	dest, err := s.cache.Path("modules", "cargo", name, version, "extracted")
	if err != nil {
		return nil, err
	}
	unlock := s.cache.Lock(dest)
	defer unlock()
	if entries, err := os.ReadDir(dest); err == nil && len(entries) > 0 {
		return &model.Source{
			Component: sbom.NewComponent(model.EcosystemCargo, value.Module, value.Version),
			Dir:       sbom.SingleRoot(dest),
		}, nil
	}

	endpoint := cratesAPI + "/" + name + "/" + version + "/download"
	data, err := s.fetcher.Get(ctx, endpoint, 0, "sources", "cargo", name, version+".crate")
	if err != nil {
		return nil, err
	}
	root, err := sbom.ExtractTarGzBytes(data, dest)
	if err != nil {
		_ = os.RemoveAll(dest)
		return nil, fmt.Errorf("cargo source %s@%s: %w", value.Module, value.Version, err)
	}
	return &model.Source{
		Component: sbom.NewComponent(model.EcosystemCargo, value.Module, value.Version),
		Dir:       root,
	}, nil
}
