package gradle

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

func TestGenerateWithWrapperWithoutModifyingBuildScript(t *testing.T) {
	root := t.TempDir()
	buildScript := filepath.Join(root, "build.gradle")
	if err := os.WriteFile(buildScript, []byte("plugins { id 'java' }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(fixture, []byte(fixtureBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(root, "gradlew")
	script := `#!/bin/sh
mkdir -p build/reports/cyclonedx
cp "$FIXTURE" build/reports/cyclonedx/bom.json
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
	if result.SBOM == nil || result.SBOM.Main == nil {
		t.Fatalf("unexpected result: %#v", result)
	}
	if !result.WroteWorkspace {
		t.Fatal("Gradle adapter should report workspace writes")
	}
	after, err := os.ReadFile(buildScript)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "plugins { id 'java' }\n" {
		t.Fatalf("build.gradle was modified: %s", after)
	}
}

func TestDetect(t *testing.T) {
	root := t.TempDir()
	if detected, _ := New().Detect(context.Background(), root); detected {
		t.Fatal("empty directory detected as Gradle")
	}
	if err := os.WriteFile(filepath.Join(root, "build.gradle.kts"), []byte("plugins {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if detected, _ := New().Detect(context.Background(), root); !detected {
		t.Fatal("Gradle project not detected")
	}
}
