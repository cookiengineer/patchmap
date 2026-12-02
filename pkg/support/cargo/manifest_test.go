package cargo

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
	manifest := `[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1.0.200"
log = { version = "0.4.20", optional = true }
`
	lock := `version = 3

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "log",
 "serde",
]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "log"
version = "0.4.20"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
`
	if err := os.WriteFile(filepath.Join(root, "Cargo.toml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Cargo.lock"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := NewManifest().Generate(context.Background(), root, sbom.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM.Main == nil || result.SBOM.Main.Module != "demo" || result.SBOM.Main.PURL != "pkg:cargo/demo@0.1.0" {
		t.Fatalf("unexpected main: %#v", result.SBOM.Main)
	}
	if len(result.SBOM.Components) != 2 {
		t.Fatalf("unexpected components: %#v", result.SBOM.Components)
	}
	byModule := map[string]model.Component{}
	for _, component := range result.SBOM.Components {
		byModule[component.Module] = component
	}
	if !byModule["serde"].Direct || byModule["serde"].PURL != "pkg:cargo/serde@1.0.200" {
		t.Fatalf("serde not direct: %#v", byModule["serde"])
	}
	if len(byModule["serde"].Hashes) != 1 || byModule["serde"].Hashes[0].Algorithm != "SHA-256" {
		t.Fatalf("serde checksum missing: %#v", byModule["serde"])
	}
	if !hasEdge(result.SBOM.Edges, result.SBOM.Main.BOMRef, byModule["serde"].BOMRef) {
		t.Fatalf("main -> serde edge missing: %#v", result.SBOM.Edges)
	}
}

func hasEdge(edges []model.Edge, from, to string) bool {
	for _, edge := range edges {
		if edge.From == from && edge.To == to {
			return true
		}
	}
	return false
}
