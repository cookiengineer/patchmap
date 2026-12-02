// Package lint turns patchmap reports into linter-style source diagnostics.
package lint

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Severity levels.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
	SeverityInfo    = "info"
)

// Options controls diagnostic generation.
type Options struct {
	Security bool
	FailOn   string
	Targets  map[string]string
}

// FromReport converts a scan report into sorted, deduplicated diagnostics.
func FromReport(report *model.Report, opts Options) []model.Diagnostic {
	if report == nil {
		return nil
	}
	diagnostics := make([]model.Diagnostic, 0)
	for _, recommendation := range SelectRecommendations(report) {
		diagnostics = append(diagnostics, breakingDiagnostics(recommendation)...)
	}
	if opts.Security {
		diagnostics = append(diagnostics, vulnerabilityDiagnostics(report.Findings)...)
	}
	return dedupeAndSort(diagnostics)
}

// SelectRecommendations picks one recommended candidate per component.
func SelectRecommendations(report *model.Report) []model.Recommendation {
	if report == nil {
		return nil
	}
	selected := make([]model.Recommendation, 0, len(report.Components))
	for _, component := range report.Components {
		if len(component.Recommendations) == 0 {
			continue
		}
		best := component.Recommendations[0]
		for _, candidate := range component.Recommendations[1:] {
			if recommendationScore(candidate) > recommendationScore(best) {
				best = candidate
			}
		}
		selected = append(selected, best)
	}
	return selected
}

func recommendationScore(recommendation model.Recommendation) int {
	score := 0
	switch recommendation.Verdict {
	case model.VerdictCompatible:
		score += 1000
	case model.VerdictCompatibleWithCaveat:
		score += 500
	case model.VerdictUnknown:
		score += 100
	}
	score += len(recommendation.Fixed) * 50
	score -= len(recommendation.Remaining) * 40
	switch recommendation.Delta.Kind {
	case model.DeltaPatch:
		score += 30
	case model.DeltaMinor:
		score += 20
	case model.DeltaMajor:
		score += 10
	case model.DeltaPrerelease:
		score += 5
	}
	return score
}

func breakingDiagnostics(recommendation model.Recommendation) []model.Diagnostic {
	diagnostics := make([]model.Diagnostic, 0)
	changes := changesByKey(recommendation)
	for _, reason := range recommendation.Reasons {
		switch reason.Code {
		case "breaking-change-used":
			change := changes[symbolKey(reason.Symbol)]
			for _, location := range reason.Locations {
				diagnostic := locationDiagnostic(recommendation, location)
				diagnostic.Severity = SeverityError
				diagnostic.Code = breakingCode(change)
				diagnostic.Message = breakingMessage(recommendation, reason, change)
				if reason.Symbol != nil {
					ref := *reason.Symbol
					diagnostic.Symbol = &ref
				}
				applyChange(&diagnostic, change)
				diagnostics = append(diagnostics, diagnostic)
			}
		case "unkeyed-literal-field-added":
			change := changes[symbolKey(reason.Symbol)]
			for _, location := range reason.Locations {
				diagnostic := locationDiagnostic(recommendation, location)
				diagnostic.Severity = SeverityError
				diagnostic.Code = "unkeyed-literal-field-added"
				diagnostic.Message = reason.Message + "; upgrade " + recommendation.Component.Module + " " + recommendation.Current.Version + " -> " + recommendation.Candidate.Version
				if reason.Symbol != nil {
					ref := *reason.Symbol
					diagnostic.Symbol = &ref
				}
				applyChange(&diagnostic, change)
				diagnostics = append(diagnostics, diagnostic)
			}
		case "implementation-change-used":
			change := changes[symbolKey(reason.Symbol)]
			for _, location := range reason.Locations {
				diagnostic := locationDiagnostic(recommendation, location)
				diagnostic.Severity = SeverityWarning
				diagnostic.Code = "behavior-change"
				diagnostic.Message = reason.Message + "; upgrade " + recommendation.Component.Module + " " + recommendation.Current.Version + " -> " + recommendation.Candidate.Version
				if reason.Symbol != nil {
					ref := *reason.Symbol
					diagnostic.Symbol = &ref
				}
				applyChange(&diagnostic, change)
				diagnostics = append(diagnostics, diagnostic)
			}
		}
	}
	return diagnostics
}

func vulnerabilityDiagnostics(findings []model.Finding) []model.Diagnostic {
	diagnostics := make([]model.Diagnostic, 0)
	for _, finding := range findings {
		for _, location := range finding.Locations {
			severity := SeverityWarning
			if finding.Reachability == model.ReachabilityUsed {
				severity = SeverityError
			}
			message := fmt.Sprintf("%s affects %s", finding.ID, finding.Summary)
			if len(finding.FixedVersions) > 0 {
				message += "; fixed in " + strings.Join(finding.FixedVersions, ", ")
			}
			if finding.Reachability != "" {
				message += "; reachability=" + string(finding.Reachability)
			}
			diagnostics = append(diagnostics, model.Diagnostic{
				File:      location.File,
				Line:      location.Line,
				Column:    location.Column,
				Severity:  severity,
				Code:      "vulnerability-reachable",
				Message:   message,
				Symbol:    &location.Symbol,
				FindingID: finding.ID,
			})
		}
	}
	return diagnostics
}

func locationDiagnostic(recommendation model.Recommendation, location model.UsageRef) model.Diagnostic {
	return model.Diagnostic{
		File:      location.File,
		Line:      location.Line,
		Column:    location.Column,
		Component: recommendation.Component,
		Candidate: recommendation.Candidate,
	}
}

func changesByKey(recommendation model.Recommendation) map[string]*model.SymbolChange {
	result := make(map[string]*model.SymbolChange)
	if recommendation.Diff != nil {
		for pkgIndex := range recommendation.Diff.Packages {
			pkg := &recommendation.Diff.Packages[pkgIndex]
			for changeIndex := range pkg.Changes {
				change := &pkg.Changes[changeIndex]
				result[change.Ref.Key()] = change
			}
		}
	}
	for index := range recommendation.Impact {
		change := &recommendation.Impact[index]
		if _, ok := result[change.Ref.Key()]; !ok {
			result[change.Ref.Key()] = change
		}
	}
	return result
}

func symbolKey(symbol *model.SymbolRef) string {
	if symbol == nil {
		return ""
	}
	return symbol.Key()
}

func breakingCode(change *model.SymbolChange) string {
	if change == nil {
		return "breaking-change"
	}
	switch change.Category {
	case model.CategorySignature:
		return "breaking-signature"
	case model.CategoryType:
		return "breaking-type"
	case model.CategoryField:
		return "breaking-field"
	case model.CategoryInterface:
		return "breaking-interface"
	case model.CategoryConst:
		return "breaking-const"
	default:
		if change.Kind == model.ChangeRemoved {
			return "breaking-removed"
		}
		return "breaking-change"
	}
}

func breakingMessage(recommendation model.Recommendation, reason model.Reason, change *model.SymbolChange) string {
	message := reason.Message
	if change != nil && len(change.Details) > 0 {
		message += ": " + strings.Join(change.Details, "; ")
	}
	message += "; upgrade " + recommendation.Component.Module + " " + recommendation.Current.Version + " -> " + recommendation.Candidate.Version
	return message
}

func applyChange(diagnostic *model.Diagnostic, change *model.SymbolChange) {
	if change == nil {
		return
	}
	diagnostic.Details = append([]string(nil), change.Details...)
	diagnostic.Old = symbolValue(change.Before)
	diagnostic.New = symbolValue(change.After)
	if change.Kind == model.ChangeRemoved && diagnostic.New == "" {
		diagnostic.New = "<removed>"
	}
}

func symbolValue(symbol *model.Symbol) string {
	if symbol == nil {
		return ""
	}
	if symbol.Signature != "" {
		return symbol.Signature
	}
	return symbol.Underlying
}

func dedupeAndSort(diagnostics []model.Diagnostic) []model.Diagnostic {
	seen := make(map[string]bool)
	result := make([]model.Diagnostic, 0, len(diagnostics))
	for _, diagnostic := range diagnostics {
		key := fmt.Sprintf("%s:%d:%d:%s:%s", diagnostic.File, diagnostic.Line, diagnostic.Column, diagnostic.Code, diagnostic.FindingID)
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, diagnostic)
	}
	sort.Slice(result, func(i, j int) bool {
		left, right := result[i], result[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.Column != right.Column {
			return left.Column < right.Column
		}
		if left.Code != right.Code {
			return left.Code < right.Code
		}
		return left.Message < right.Message
	})
	return result
}

// HasFailures reports whether diagnostics violate the fail policy.
func HasFailures(diagnostics []model.Diagnostic, failOn string) bool {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "", "none":
		return false
	case "warning", "warn":
		for _, diagnostic := range diagnostics {
			if diagnostic.Severity == SeverityError || diagnostic.Severity == SeverityWarning {
				return true
			}
		}
		return false
	case "error", "errors":
		for _, diagnostic := range diagnostics {
			if diagnostic.Severity == SeverityError {
				return true
			}
		}
		return false
	default:
		return false
	}
}
