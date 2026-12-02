package e2e

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func decodeJSON[T any](t *testing.T, value string) T {
	t.Helper()
	var result T
	if err := json.Unmarshal([]byte(value), &result); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, value)
	}
	return result
}

func findPosition(t *testing.T, path, token string) (line, column int) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		if index := strings.Index(line, token); index >= 0 {
			return lineNumber, index + 1
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	t.Fatalf("token %q not found in %s", token, path)
	return 0, 0
}

func findDiagnostic(diagnostics []model.Diagnostic, code string) *model.Diagnostic {
	for index := range diagnostics {
		if diagnostics[index].Code == code {
			return &diagnostics[index]
		}
	}
	return nil
}

func findRecommendation(report *model.Report, module string) *model.Recommendation {
	for componentIndex := range report.Components {
		component := &report.Components[componentIndex]
		if component.Component.Module != module {
			continue
		}
		var best *model.Recommendation
		for index := range component.Recommendations {
			recommendation := &component.Recommendations[index]
			if best == nil || recommendation.Verdict == model.VerdictIncompatible {
				best = recommendation
			}
		}
		return best
	}
	return nil
}

func hasReason(recommendation *model.Recommendation, code string) bool {
	if recommendation == nil {
		return false
	}
	for _, reason := range recommendation.Reasons {
		if reason.Code == code {
			return true
		}
	}
	return false
}
