package nuget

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
      "bom-ref": "pkg:nuget/Example.Demo@1.0.0",
      "name": "Example.Demo",
      "version": "1.0.0",
      "purl": "pkg:nuget/Example.Demo@1.0.0"
    }
  },
  "components": []
}`

func TestCycloneDXGenerateWithoutModifyingProject(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "Demo.csproj")
	if err := os.WriteFile(project, []byte("<Project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(fixture, []byte(fixtureBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	tool := filepath.Join(binDir, "dotnet-CycloneDX")
	script := `#!/bin/sh
out=""
name="bom.json"
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -fn) name="$2"; shift ;;
  esac
  shift
done
mkdir -p "$out"
cp "$FIXTURE" "$out/$name"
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
	if result.SBOM == nil || result.SBOM.Main == nil || result.SBOM.Main.Module != "Example.Demo" {
		t.Fatalf("unexpected result: %#v", result)
	}
	after, err := os.ReadFile(project)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "<Project/>" {
		t.Fatalf("Demo.csproj was modified: %s", after)
	}
}
