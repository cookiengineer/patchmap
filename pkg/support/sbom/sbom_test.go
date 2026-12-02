package sbom

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cookiengineer/patchmap/internal/cdx"
	"github.com/cookiengineer/patchmap/pkg/model"
)

func writeTestBOM(t *testing.T, path, module string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	sbom := &model.SBOM{
		Main: &model.Component{
			Ecosystem: model.EcosystemJava,
			Module:    module,
			Version:   "1.0.0",
			PURL:      "pkg:maven/example/" + module + "@1.0.0",
			BOMRef:    "pkg:maven/example/" + module + "@1.0.0",
			Main:      true,
		},
		Components: []model.Component{{
			Ecosystem: model.EcosystemJava,
			Module:    "org.example/dep",
			Version:   "2.0.0",
			PURL:      "pkg:maven/org.example/dep@2.0.0",
			BOMRef:    "pkg:maven/org.example/dep@2.0.0",
		}},
	}
	if err := cdx.Encode(file, sbom, cdx.FormatJSON); err != nil {
		t.Fatal(err)
	}
}

func TestLocatorFindsFreshAndStaleCandidates(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "pom.xml")
	if err := os.WriteFile(manifest, []byte("<project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(manifest, old, old); err != nil {
		t.Fatal(err)
	}

	freshPath := filepath.Join(root, "target", "bom.json")
	writeTestBOM(t, freshPath, "fresh")
	stalePath := filepath.Join(root, "target", "old-bom.cdx.json")
	writeTestBOM(t, stalePath, "stale")
	if err := os.Chtimes(stalePath, old.Add(-time.Hour), old.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	ignoredPath := filepath.Join(root, "node_modules", "bom.json")
	writeTestBOM(t, ignoredPath, "ignored")

	candidates, err := NewLocator().Locate(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 2 {
		t.Fatalf("expected two candidates, got %#v", candidates)
	}
	if !candidates[0].Fresh || candidates[0].Path != freshPath {
		t.Fatalf("fresh candidate not first: %#v", candidates)
	}
	if candidates[1].Fresh {
		t.Fatalf("stale candidate marked fresh: %#v", candidates[1])
	}
	for _, candidate := range candidates {
		if candidate.BOM == nil || candidate.Main == nil {
			t.Fatalf("candidate not decoded: %#v", candidate)
		}
	}
}

func TestLocatorDeduplicatesContent(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(root, "bom.json")
	second := filepath.Join(root, "sbom.json")
	writeTestBOM(t, first, "same")
	data, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, data, 0o600); err != nil {
		t.Fatal(err)
	}
	candidates, err := NewLocator().Locate(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("expected deduplicated candidate, got %#v", candidates)
	}
}

func TestReadFirstBOM(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "bom.json")
	writeTestBOM(t, path, "test")
	sbom, found, format, err := ReadFirstBOM([]string{filepath.Join(root, "missing.json"), path})
	if err != nil {
		t.Fatal(err)
	}
	if found != path || format != "json" || sbom.Main == nil {
		t.Fatalf("unexpected result: %q %q %#v", found, format, sbom)
	}
}

func TestRunCommandMissing(t *testing.T) {
	_, err := RunCommand(context.Background(), Command{Name: "missing", Executable: "patchmap-command-that-does-not-exist"}, Options{})
	if err == nil {
		t.Fatal("expected missing command error")
	}
}
