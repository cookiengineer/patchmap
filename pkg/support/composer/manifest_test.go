package composer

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
	manifest := `{
  "name": "example/app",
  "version": "1.0.0",
  "require": {"monolog/monolog": "^3.0"},
  "require-dev": {"phpunit/phpunit": "^10.0"}
}`
	lock := `{
  "packages": [
    {"name": "monolog/monolog", "version": "3.6.0", "dist": {"type": "zip", "url": "https://example.test/a.zip", "shasum": "abc"}, "require": {"php": ">=8.1", "psr/log": "^3.0"}},
    {"name": "psr/log", "version": "3.0.0", "require": {"php": ">=8.0"}}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "10.5.0"}
  ]
}`
	if err := os.WriteFile(filepath.Join(root, "composer.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "composer.lock"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := NewManifest().Generate(context.Background(), root, sbom.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM.Main == nil || result.SBOM.Main.Module != "example/app" {
		t.Fatalf("unexpected main: %#v", result.SBOM.Main)
	}
	byModule := map[string]model.Component{}
	for _, component := range result.SBOM.Components {
		byModule[component.Module] = component
	}
	if len(byModule) != 3 {
		t.Fatalf("unexpected components: %#v", byModule)
	}
	if !byModule["monolog/monolog"].Direct || byModule["monolog/monolog"].PURL != "pkg:composer/monolog/monolog@3.6.0" {
		t.Fatalf("monolog mismatch: %#v", byModule["monolog/monolog"])
	}
	if !byModule["phpunit/phpunit"].TestOnly {
		t.Fatalf("phpunit not marked test-only: %#v", byModule["phpunit/phpunit"])
	}
	if len(byModule["monolog/monolog"].Hashes) != 1 || byModule["monolog/monolog"].Hashes[0].Algorithm != "SHA-1" {
		t.Fatalf("hash missing: %#v", byModule["monolog/monolog"])
	}
}
