package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cookiengineer/patchmap/internal/config"
	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestGenerateSBOMWithNativeEcosystems(t *testing.T) {
	configValue := config.Default()
	configValue.CacheDir = t.TempDir()
	engine, err := New(configValue)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Cargo.toml"), []byte("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n\n[dependencies]\nserde = \"1.0.200\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Cargo.lock"), []byte("version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := engine.GenerateSBOMWith(context.Background(), root, "cargo")
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM == nil || result.SBOM.Main == nil || result.SBOM.Main.Ecosystem != model.EcosystemCargo {
		t.Fatalf("unexpected SBOM: %#v", result)
	}
	if len(result.SBOM.Components) != 1 || result.SBOM.Components[0].Module != "serde" {
		t.Fatalf("unexpected components: %#v", result.SBOM.Components)
	}
	if _, ok := engine.Ecosystems.Get(model.EcosystemCargo); !ok {
		t.Fatal("cargo support not registered")
	}
	if _, ok := engine.Ecosystems.Get(model.EcosystemRubyGems); !ok {
		t.Fatal("ruby support not registered")
	}
}
