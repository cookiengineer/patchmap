package python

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
      "bom-ref": "pkg:pypi/example@1.0.0",
      "name": "example",
      "version": "1.0.0",
      "purl": "pkg:pypi/example@1.0.0"
    }
  },
  "components": []
}`

func TestGenerateRequirementsWithoutModifyingFiles(t *testing.T) {
	root := t.TempDir()
	requirements := filepath.Join(root, "requirements.txt")
	if err := os.WriteFile(requirements, []byte("requests==2.31.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(fixture, []byte(fixtureBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	tool := filepath.Join(binDir, "cyclonedx-py")
	script := `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output-file) out="$2"; shift ;;
    --output-file=*) out="${1#*=}" ;;
  esac
  shift
done
cp "$FIXTURE" "$out"
`
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	result, err := New().Generate(context.Background(), root, sbom.Options{
		Env: []string{"FIXTURE=" + fixture},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM == nil || result.SBOM.Main == nil {
		t.Fatalf("unexpected result: %#v", result)
	}
	after, err := os.ReadFile(requirements)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "requests==2.31.0\n" {
		t.Fatalf("requirements.txt was modified: %s", after)
	}
}

func TestDetect(t *testing.T) {
	root := t.TempDir()
	if detected, _ := New().Detect(context.Background(), root); detected {
		t.Fatal("empty directory detected as Python")
	}
	if err := os.WriteFile(filepath.Join(root, "pyproject.toml"), []byte("[project]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if detected, _ := New().Detect(context.Background(), root); !detected {
		t.Fatal("Python project not detected")
	}
}
