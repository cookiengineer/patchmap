package ruby

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

const fixtureBOM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "bom-ref": "pkg:gem/demo@1.0.0",
      "name": "demo",
      "version": "1.0.0",
      "purl": "pkg:gem/demo@1.0.0"
    }
  },
  "components": []
}`

func TestCycloneDXGenerateWithoutModifyingLockfile(t *testing.T) {
	root := t.TempDir()
	lock := filepath.Join(root, "Gemfile.lock")
	if err := os.WriteFile(lock, []byte("GEM\n  specs:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(fixture, []byte(fixtureBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	tool := filepath.Join(binDir, "cyclonedx-ruby")
	script := `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
  esac
  shift
done
cp "$FIXTURE" "$out"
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
	after, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "GEM\n  specs:\n" {
		t.Fatalf("Gemfile.lock was modified: %s", after)
	}
}
