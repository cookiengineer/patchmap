package lint

import (
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func breakingReport() *model.Report {
	ref := model.SymbolRef{Package: "example.com/dep/pkg", Name: "Run", Kind: model.SymbolFunc}
	component := model.Component{Module: "example.com/dep", Version: "v1.0.0"}
	return &model.Report{
		Components: []model.ComponentReport{{
			Component: component,
			Recommendations: []model.Recommendation{{
				Component: component,
				Current:   model.Release{Module: component.Module, Version: "v1.0.0"},
				Candidate: model.Release{Module: component.Module, Version: "v1.1.0"},
				Verdict:   model.VerdictIncompatible,
				Diff: &model.APIDiff{Packages: []model.PackageDiff{{
					Package: "example.com/dep/pkg",
					Changes: []model.SymbolChange{{
						Ref: ref, Kind: model.ChangeChanged, Category: model.CategorySignature,
						Breaking: true,
						Before:   &model.Symbol{Ref: ref, Signature: "func(int) error"},
						After:    &model.Symbol{Ref: ref, Signature: "func(string) error"},
						Details:  []string{"signature changed"},
					}},
				}}},
				Reasons: []model.Reason{{
					Code: "breaking-change-used", Symbol: &ref,
					Locations: []model.UsageRef{{Symbol: ref, File: "main.go", Line: 7, Column: 2}},
				}},
			}},
		}},
	}
}

func TestBreakingDiagnostic(t *testing.T) {
	diagnostics := FromReport(breakingReport(), Options{})
	if len(diagnostics) != 1 {
		t.Fatalf("expected one diagnostic, got %#v", diagnostics)
	}
	diagnostic := diagnostics[0]
	if diagnostic.File != "main.go" || diagnostic.Line != 7 || diagnostic.Column != 2 {
		t.Fatalf("wrong location: %#v", diagnostic)
	}
	if diagnostic.Severity != SeverityError || diagnostic.Code != "breaking-signature" {
		t.Fatalf("wrong classification: %#v", diagnostic)
	}
	if diagnostic.Old != "func(int) error" || diagnostic.New != "func(string) error" {
		t.Fatalf("wrong old/new: %#v", diagnostic)
	}
	if !HasFailures(diagnostics, "error") {
		t.Fatal("expected failure")
	}
}

func TestSafeReportHasNoDiagnostics(t *testing.T) {
	report := breakingReport()
	report.Components[0].Recommendations[0].Verdict = model.VerdictCompatible
	report.Components[0].Recommendations[0].Reasons = nil
	report.Components[0].Recommendations[0].Diff.Packages[0].Changes = nil
	if diagnostics := FromReport(report, Options{}); len(diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics: %#v", diagnostics)
	}
}

func TestVulnerabilityLocations(t *testing.T) {
	report := &model.Report{Findings: []model.Finding{{
		ID:            "GO-TEST-1",
		Summary:       "test vulnerability",
		FixedVersions: []string{"v1.2.0"},
		Reachability:  model.ReachabilityUsed,
		Locations: []model.UsageRef{{
			File: "main.go", Line: 11, Column: 4,
			Symbol: model.SymbolRef{Package: "example.com/dep/pkg", Name: "Run"},
		}},
	}}}
	if diagnostics := FromReport(report, Options{}); len(diagnostics) != 0 {
		t.Fatalf("security diagnostics should be opt-in: %#v", diagnostics)
	}
	diagnostics := FromReport(report, Options{Security: true})
	if len(diagnostics) != 1 || diagnostics[0].Code != "vulnerability-reachable" || diagnostics[0].Line != 11 {
		t.Fatalf("unexpected diagnostics: %#v", diagnostics)
	}
}

func TestSelectBestRecommendation(t *testing.T) {
	component := model.Component{Module: "example.com/dep"}
	report := &model.Report{Components: []model.ComponentReport{{
		Component: component,
		Recommendations: []model.Recommendation{
			{Component: component, Candidate: model.Release{Version: "v1.1.0"}, Verdict: model.VerdictCompatibleWithCaveat},
			{Component: component, Candidate: model.Release{Version: "v1.2.0"}, Verdict: model.VerdictCompatible, Remaining: []model.Finding{{ID: "x"}}},
			{Component: component, Candidate: model.Release{Version: "v1.3.0"}, Verdict: model.VerdictCompatible},
		},
	}}}
	selected := SelectRecommendations(report)
	if len(selected) != 1 || selected[0].Candidate.Version != "v1.3.0" {
		t.Fatalf("unexpected selection: %#v", selected)
	}
}
