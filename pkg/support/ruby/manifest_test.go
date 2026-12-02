package ruby

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

func TestManifestGenerate(t *testing.T) {
	root := t.TempDir()
	gemspec := `Gem::Specification.new do |spec|
  spec.name = "demo"
  spec.version = "1.0.0"
end`
	lock := `GEM
  remote: https://rubygems.org/
  specs:
    rack (3.0.0)
    rails (7.1.0)
      rack (>= 2.2)

PLATFORMS
  ruby

DEPENDENCIES
  rails (~> 7.1.0)

CHECKSUMS
  rack (3.0.0) sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  rails (7.1.0) sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

BUNDLED WITH
   2.5.0
`
	if err := os.WriteFile(filepath.Join(root, "demo.gemspec"), []byte(gemspec), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Gemfile.lock"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := NewManifest().Generate(context.Background(), root, sbom.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM.Main == nil || result.SBOM.Main.Module != "demo" || result.SBOM.Main.Version != "1.0.0" {
		t.Fatalf("unexpected main: %#v", result.SBOM.Main)
	}
	if len(result.SBOM.Components) != 2 {
		t.Fatalf("unexpected components: %#v", result.SBOM.Components)
	}
	byModule := map[string]model.Component{}
	for _, component := range result.SBOM.Components {
		byModule[component.Module] = component
	}
	if !byModule["rails"].Direct || byModule["rails"].PURL != "pkg:gem/rails@7.1.0" {
		t.Fatalf("rails mismatch: %#v", byModule["rails"])
	}
	if len(byModule["rack"].Hashes) != 1 || byModule["rack"].Hashes[0].Algorithm != "SHA-256" {
		t.Fatalf("rack checksum missing: %#v", byModule["rack"])
	}
}
