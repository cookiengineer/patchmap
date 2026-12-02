package maven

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
      "bom-ref": "pkg:maven/example/fixture@1.0.0",
      "name": "example/fixture",
      "version": "1.0.0",
      "purl": "pkg:maven/example/fixture@1.0.0"
    }
  },
  "components": []
}`

func TestGenerateWithWrapperWithoutModifyingPOM(t *testing.T) {
	root := t.TempDir()
	pom := filepath.Join(root, "pom.xml")
	if err := os.WriteFile(pom, []byte("<project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(fixture, []byte(fixtureBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(root, "mvnw")
	script := `#!/bin/sh
out=""
name=""
for arg in "$@"; do
  case "$arg" in
    -DoutputDirectory=*) out="${arg#-DoutputDirectory=}" ;;
    -DoutputName=*) name="${arg#-DoutputName=}" ;;
  esac
done
mkdir -p "$out"
cp "$FIXTURE" "$out/$name.json"
`
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	result, err := New().Generate(context.Background(), root, sbom.Options{
		Env: []string{"FIXTURE=" + fixture},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM == nil || result.SBOM.Main == nil || result.SBOM.Main.Module != "example:fixture" {
		t.Fatalf("unexpected result: %#v", result)
	}
	after, err := os.ReadFile(pom)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "<project/>" {
		t.Fatalf("pom.xml was modified: %s", after)
	}
}

func TestDetect(t *testing.T) {
	root := t.TempDir()
	if detected, _ := New().Detect(context.Background(), root); detected {
		t.Fatal("empty directory detected as Maven")
	}
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte("<project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if detected, _ := New().Detect(context.Background(), root); !detected {
		t.Fatal("Maven project not detected")
	}
}
