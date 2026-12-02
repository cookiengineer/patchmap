package cargo

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

const fixtureBOM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "bom-ref": "pkg:cargo/demo@1.0.0",
      "name": "demo",
      "version": "1.0.0",
      "purl": "pkg:cargo/demo@1.0.0"
    }
  },
  "components": []
}`

func TestCycloneDXGenerateCleansWorkspaceOutput(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "Cargo.toml")
	if err := os.WriteFile(manifest, []byte("[package]\nname = \"demo\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(fixture, []byte(fixtureBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	tool := filepath.Join(binDir, "cargo-cyclonedx")
	script := `#!/bin/sh
name=""
while [ $# -gt 0 ]; do
  case "$1" in
    --override-filename) name="$2"; shift ;;
  esac
  shift
done
cp "$FIXTURE" "./$name.json"
`
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	result, err := NewCycloneDX().Generate(context.Background(), root, sbom.Options{
		Env: []string{"FIXTURE=" + fixture},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM == nil || result.SBOM.Main == nil || result.SBOM.Main.Module != "demo" {
		t.Fatalf("unexpected result: %#v", result)
	}
	if matches, _ := filepath.Glob(filepath.Join(root, "patchmap-bom-*.json")); len(matches) != 0 {
		t.Fatalf("temporary BOM was not removed: %#v", matches)
	}
	after, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "[package]\nname = \"demo\"\n" {
		t.Fatalf("Cargo.toml was modified: %s", after)
	}
}
