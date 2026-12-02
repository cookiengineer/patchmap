package risk

import (
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func usageWith(symbols ...model.SymbolRef) *model.UsageIndex {
	index := &model.UsageIndex{Symbols: make(map[string][]model.UsageRef), Packages: make(map[string][]string)}
	for _, symbol := range symbols {
		index.Symbols[symbol.Key()] = []model.UsageRef{{
			Symbol: symbol,
			File:   "main.go",
			Line:   10,
		}}
	}
	return index
}

func TestEvaluateBreakingUsed(t *testing.T) {
	ref := model.SymbolRef{Package: "example.com/dep/pkg", Name: "Run", Kind: model.SymbolFunc}
	diff := &model.APIDiff{
		Summary: model.DiffSummary{Breaking: 1},
		Packages: []model.PackageDiff{{
			Package: "example.com/dep/pkg",
			Changes: []model.SymbolChange{{
				Ref: ref, Kind: model.ChangeChanged, Breaking: true,
				Details: []string{"signature changed"},
			}},
		}},
	}
	recommendation := Evaluate(Input{
		Component: model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		Current:   model.Release{Version: "v1.0.0"},
		Candidate: model.Release{Version: "v1.1.0"},
		Delta:     model.Delta{Kind: model.DeltaMinor},
		Diff:      diff,
		Usage:     usageWith(ref),
		Verified:  true,
	})
	if recommendation.Verdict != model.VerdictIncompatible {
		t.Fatalf("expected incompatible, got %s", recommendation.Verdict)
	}
	if recommendation.Confidence != model.ConfidenceHigh {
		t.Fatalf("expected high confidence, got %s", recommendation.Confidence)
	}
	if len(recommendation.Impact) != 1 {
		t.Fatalf("expected impact, got %#v", recommendation.Impact)
	}
}

func TestEvaluateBreakingUnusedIsCompatible(t *testing.T) {
	ref := model.SymbolRef{Package: "example.com/dep/pkg", Name: "Unused", Kind: model.SymbolFunc}
	diff := &model.APIDiff{
		Summary: model.DiffSummary{Breaking: 1},
		Packages: []model.PackageDiff{{
			Package: "example.com/dep/pkg",
			Changes: []model.SymbolChange{{Ref: ref, Kind: model.ChangeRemoved, Breaking: true}},
		}},
	}
	recommendation := Evaluate(Input{
		Component: model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		Current:   model.Release{Version: "v1.0.0"},
		Candidate: model.Release{Version: "v1.1.0"},
		Delta:     model.Delta{Kind: model.DeltaMinor},
		Diff:      diff,
		Usage:     usageWith(),
		Verified:  true,
	})
	if recommendation.Verdict != model.VerdictCompatible {
		t.Fatalf("expected compatible, got %s", recommendation.Verdict)
	}
}

func TestEvaluateBodyChangeCaveat(t *testing.T) {
	ref := model.SymbolRef{Package: "example.com/dep/pkg", Name: "Run", Kind: model.SymbolFunc}
	diff := &model.APIDiff{
		Summary: model.DiffSummary{BodyChanged: 1},
		Packages: []model.PackageDiff{{
			Package: "example.com/dep/pkg",
			Changes: []model.SymbolChange{{Ref: ref, Kind: model.ChangeBodyChanged, BodyChanged: true}},
		}},
	}
	recommendation := Evaluate(Input{
		Component: model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		Current:   model.Release{Version: "v1.0.0"},
		Candidate: model.Release{Version: "v1.0.1"},
		Delta:     model.Delta{Kind: model.DeltaPatch},
		Diff:      diff,
		Usage:     usageWith(ref),
		Verified:  true,
	})
	if recommendation.Verdict != model.VerdictCompatibleWithCaveat {
		t.Fatalf("expected caveat, got %s", recommendation.Verdict)
	}
}

func TestEvaluateUnknownUsage(t *testing.T) {
	recommendation := Evaluate(Input{
		Component: model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		Current:   model.Release{Version: "v1.0.0"},
		Candidate: model.Release{Version: "v1.0.1"},
		Diff:      &model.APIDiff{},
		Usage:     nil,
		Verified:  true,
	})
	if recommendation.Verdict != model.VerdictCompatibleWithCaveat || recommendation.Confidence != model.ConfidenceLow {
		t.Fatalf("unexpected result: %#v", recommendation)
	}
}

func TestAnnotateFindings(t *testing.T) {
	findings := []model.Finding{{
		ID:               "GO-1",
		Module:           "example.com/dep",
		AffectedPackages: []string{"example.com/dep/pkg"},
		AffectedSymbols:  []model.SymbolRef{{Package: "example.com/dep/pkg", Name: "Run"}},
	}}
	usage := usageWith(model.SymbolRef{Package: "example.com/dep/pkg", Name: "Run", Kind: model.SymbolFunc})
	annotated := AnnotateFindings(findings, usage)
	if annotated[0].Reachability != model.ReachabilityUsed {
		t.Fatalf("expected used reachability, got %s", annotated[0].Reachability)
	}
	usage.Symbols = map[string][]model.UsageRef{}
	usage.Packages["example.com/app"] = []string{"example.com/dep/pkg"}
	annotated = AnnotateFindings(findings, usage)
	if annotated[0].Reachability != model.ReachabilityImported {
		t.Fatalf("expected imported reachability, got %s", annotated[0].Reachability)
	}
}

func TestEvaluateUnkeyedFieldAddition(t *testing.T) {
	ref := model.SymbolRef{Package: "example.com/dep/pkg", Name: "Config", Kind: model.SymbolType}
	diff := &model.APIDiff{
		Packages: []model.PackageDiff{{
			Package: "example.com/dep/pkg",
			Changes: []model.SymbolChange{{
				Ref: ref, Kind: model.ChangeChanged, Category: model.CategoryField,
				Details: []string{"field Added added (unkeyed literals may break)"},
			}},
		}},
	}
	usage := &model.UsageIndex{
		Symbols:         map[string][]model.UsageRef{},
		UnkeyedLiterals: map[string][]model.UsageRef{ref.Key(): {{Symbol: ref, File: "main.go", Line: 4}}},
	}
	recommendation := Evaluate(Input{
		Component: model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		Current:   model.Release{Version: "v1.0.0"},
		Candidate: model.Release{Version: "v1.1.0"},
		Diff:      diff,
		Usage:     usage,
		Verified:  true,
	})
	if recommendation.Verdict != model.VerdictIncompatible {
		t.Fatalf("expected incompatible, got %s", recommendation.Verdict)
	}
}

func TestEvaluateInterfaceImplementer(t *testing.T) {
	ref := model.SymbolRef{Package: "example.com/dep/pkg", Name: "Doer", Kind: model.SymbolType}
	diff := &model.APIDiff{
		Packages: []model.PackageDiff{{
			Package: "example.com/dep/pkg",
			Changes: []model.SymbolChange{{Ref: ref, Kind: model.ChangeChanged, Breaking: true, Category: model.CategoryInterface}},
		}},
	}
	usage := &model.UsageIndex{
		Symbols:         map[string][]model.UsageRef{},
		UnkeyedLiterals: map[string][]model.UsageRef{},
		Implementations: map[string][]model.UsageRef{ref.Key(): {{Symbol: ref, File: "main.go", Line: 8}}},
	}
	recommendation := Evaluate(Input{
		Component: model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		Current:   model.Release{Version: "v1.0.0"},
		Candidate: model.Release{Version: "v1.1.0"},
		Diff:      diff,
		Usage:     usage,
		Verified:  true,
	})
	if recommendation.Verdict != model.VerdictIncompatible {
		t.Fatalf("expected incompatible, got %s", recommendation.Verdict)
	}
}
