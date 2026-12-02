package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestGoScan(t *testing.T) {
	t.Run("safe-upgrade", func(t *testing.T) {
		image := manager.build(t, "safe-upgrade")
		result := manager.run(t, image, "scan", "--format", "json", ".")
		if result.ExitCode != 0 {
			t.Fatalf("scan exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		report := decodeJSON[model.Report](t, result.Stdout)
		recommendation := findRecommendation(&report, "github.com/google/uuid")
		if recommendation == nil {
			t.Fatalf("uuid recommendation missing: %#v", report.Components)
		}
		if recommendation.Verdict != model.VerdictCompatible {
			t.Fatalf("expected compatible uuid upgrade, got %#v", recommendation)
		}
	})

	t.Run("breaking-api", func(t *testing.T) {
		image := manager.build(t, "breaking-api")
		result := manager.run(t, image, "scan", "--to", "golang.org/x/text@v0.3.1", "--format", "json", ".")
		if result.ExitCode != 0 {
			t.Fatalf("scan exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		report := decodeJSON[model.Report](t, result.Stdout)
		recommendation := findRecommendation(&report, "golang.org/x/text")
		if recommendation == nil || recommendation.Verdict != model.VerdictIncompatible {
			t.Fatalf("expected incompatible x/text recommendation: %#v", recommendation)
		}
		if !hasReason(recommendation, "breaking-change-used") {
			t.Fatalf("missing breaking-change-used reason: %#v", recommendation.Reasons)
		}
		if !hasLocation(recommendation, "main.go", 13) {
			t.Fatalf("missing main.go:13 location: %#v", recommendation.Reasons)
		}
	})

	t.Run("security-symbol", func(t *testing.T) {
		image := manager.build(t, "security-symbol")
		result := manager.run(t, image, "scan", "--format", "json", ".")
		if result.ExitCode != 0 {
			t.Fatalf("scan exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		report := decodeJSON[model.Report](t, result.Stdout)
		found := false
		for _, finding := range report.Findings {
			for _, location := range finding.Locations {
				if location.File == "main.go" && location.Line == 11 {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("expected vulnerability location at main.go:11: %#v", report.Findings)
		}
	})
}

func TestGoLint(t *testing.T) {
	t.Run("breaking-api", func(t *testing.T) {
		image := manager.build(t, "breaking-api")
		result := manager.run(t, image, "lint", "--to", "golang.org/x/text@v0.3.1", "--format", "json", ".")
		if result.ExitCode != 1 {
			t.Fatalf("lint exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		diagnostics := decodeJSON[[]model.Diagnostic](t, result.Stdout)
		diagnostic := findDiagnostic(diagnostics, "breaking-signature")
		if diagnostic == nil {
			t.Fatalf("missing breaking-signature diagnostic: %#v", diagnostics)
		}
		if diagnostic.File != "main.go" || diagnostic.Line != 13 {
			t.Fatalf("wrong location: %#v", diagnostic)
		}
		if !strings.Contains(diagnostic.Old, "Locale") || !strings.Contains(diagnostic.New, "State") {
			t.Fatalf("missing old/new signatures: %#v", diagnostic)
		}
		compareGolden(t, "breaking-api-lint.json", projectDiagnostics(diagnostics))
	})

	t.Run("safe-upgrade", func(t *testing.T) {
		image := manager.build(t, "safe-upgrade")
		result := manager.run(t, image, "lint", "--to", "github.com/google/uuid@v1.6.0", "--format", "json", ".")
		if result.ExitCode != 0 {
			t.Fatalf("lint exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		diagnostics := decodeJSON[[]model.Diagnostic](t, result.Stdout)
		if len(diagnostics) != 0 {
			t.Fatalf("expected no diagnostics: %#v", diagnostics)
		}
	})

	t.Run("security-symbol", func(t *testing.T) {
		image := manager.build(t, "security-symbol")
		result := manager.run(t, image, "lint", "--security", "--to", "golang.org/x/crypto@v0.31.0", "--format", "json", ".")
		if result.ExitCode != 1 {
			t.Fatalf("lint exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		diagnostics := decodeJSON[[]model.Diagnostic](t, result.Stdout)
		found := false
		for _, diagnostic := range diagnostics {
			if diagnostic.Code == "vulnerability-reachable" && diagnostic.File == "main.go" && diagnostic.Line == 11 &&
				strings.Contains(diagnostic.Message, "v0.31.0") {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing mapped vulnerability diagnostic: %#v", diagnostics)
		}
	})
}

func hasLocation(recommendation *model.Recommendation, file string, line int) bool {
	if recommendation == nil {
		return false
	}
	for _, reason := range recommendation.Reasons {
		for _, location := range reason.Locations {
			if location.File == file && location.Line == line {
				return true
			}
		}
	}
	return false
}

type projectedDiagnostic struct {
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Severity string   `json:"severity"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Old      string   `json:"old,omitempty"`
	New      string   `json:"new,omitempty"`
	Details  []string `json:"details,omitempty"`
}

func projectDiagnostics(diagnostics []model.Diagnostic) []projectedDiagnostic {
	result := make([]projectedDiagnostic, 0, len(diagnostics))
	for _, diagnostic := range diagnostics {
		result = append(result, projectedDiagnostic{
			File: diagnostic.File, Line: diagnostic.Line, Column: diagnostic.Column,
			Severity: diagnostic.Severity, Code: diagnostic.Code, Message: diagnostic.Message,
			Old: diagnostic.Old, New: diagnostic.New, Details: diagnostic.Details,
		})
	}
	return result
}

func compareGolden[T any](t *testing.T, name string, value T) {
	t.Helper()
	actual, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	actual = append(actual, '\n')
	path := filepath.Join("testdata", "golden", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v\nactual:\n%s", path, err, actual)
	}
	var expected T
	if err := json.Unmarshal(data, &expected); err != nil {
		t.Fatalf("decode golden %s: %v", path, err)
	}
	if !reflect.DeepEqual(expected, value) {
		t.Fatalf("golden mismatch for %s\n--- expected ---\n%s\n--- actual ---\n%s", name, data, actual)
	}
}
