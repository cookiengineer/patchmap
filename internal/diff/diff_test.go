package diff

import (
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func snapshot(version string, symbols ...model.Symbol) *model.Snapshot {
	return &model.Snapshot{
		Component:  model.Component{Module: "example.com/dep", Version: version},
		ModulePath: "example.com/dep",
		Packages: []model.PackageSnapshot{{
			ImportPath: "example.com/dep/pkg",
			Name:       "pkg",
			Symbols:    symbols,
		}},
	}
}

func sym(name string, kind model.SymbolKind, signature, underlying string) model.Symbol {
	return model.Symbol{
		Ref:        model.SymbolRef{Package: "example.com/dep/pkg", Name: name, Kind: kind},
		Signature:  signature,
		Underlying: underlying,
	}
}

func TestAddedRemovedSignature(t *testing.T) {
	before := snapshot("v1.0.0",
		sym("Stable", model.SymbolFunc, "func()", ""),
		sym("Removed", model.SymbolFunc, "func()", ""),
		sym("Changed", model.SymbolFunc, "func(int)", ""),
	)
	after := snapshot("v1.1.0",
		sym("Stable", model.SymbolFunc, "func()", ""),
		sym("Changed", model.SymbolFunc, "func(string)", ""),
		sym("Added", model.SymbolFunc, "func()", ""),
	)
	result := Compare(before, after)
	if result.Summary.Added != 1 || result.Summary.Removed != 1 || result.Summary.Changed != 1 {
		t.Fatalf("unexpected summary: %#v", result.Summary)
	}
	if result.Summary.Breaking != 2 {
		t.Fatalf("expected two breaking changes, got %#v", result.Summary)
	}
}

func TestBodyChangeIsNotBreaking(t *testing.T) {
	before := model.Symbol{
		Ref:       model.SymbolRef{Package: "example.com/dep/pkg", Name: "Run", Kind: model.SymbolFunc},
		Signature: "func()",
		BodyHash:  "one",
	}
	after := before
	after.BodyHash = "two"
	result := Compare(snapshot("v1.0.0", before), snapshot("v1.0.1", after))
	if result.Summary.Breaking != 0 || result.Summary.BodyChanged != 1 {
		t.Fatalf("unexpected summary: %#v", result.Summary)
	}
	if result.Packages[0].Changes[0].Kind != model.ChangeBodyChanged {
		t.Fatalf("expected body change kind, got %s", result.Packages[0].Changes[0].Kind)
	}
}

func TestConstValueChangeIsNotBreaking(t *testing.T) {
	before := sym("Version", model.SymbolConst, "const Version = \"1.0.0\"", "string")
	after := sym("Version", model.SymbolConst, "const Version = \"1.0.1\"", "string")
	result := Compare(snapshot("v1.0.0", before), snapshot("v1.0.1", after))
	if result.Summary.Breaking != 0 {
		t.Fatalf("value change should not be breaking: %#v", result.Summary)
	}
	change := result.Packages[0].Changes[0]
	if change.Category != model.CategoryConst {
		t.Fatalf("expected const category, got %s", change.Category)
	}
}

func TestConstTypeChangeIsBreaking(t *testing.T) {
	before := sym("Version", model.SymbolConst, "const Version = 1", "int")
	after := sym("Version", model.SymbolConst, "const Version = \"1\"", "string")
	result := Compare(snapshot("v1.0.0", before), snapshot("v1.0.1", after))
	if result.Summary.Breaking != 1 {
		t.Fatalf("type change should be breaking: %#v", result.Summary)
	}
}

func TestStructFields(t *testing.T) {
	before := sym("Config", model.SymbolType, "type Config struct{A string}", "struct{A string}")
	before.Fields = []model.Field{{Name: "A", Type: "string", Exported: true}}
	after := sym("Config", model.SymbolType, "type Config struct{A int; B string}", "struct{A int; B string}")
	after.Fields = []model.Field{
		{Name: "A", Type: "int", Exported: true},
		{Name: "B", Type: "string", Exported: true},
	}
	result := Compare(snapshot("v1.0.0", before), snapshot("v1.0.1", after))
	if result.Summary.Breaking != 1 {
		t.Fatalf("field removal/type change should be breaking: %#v", result.Summary)
	}
	if len(result.Packages[0].Changes[0].Details) < 2 {
		t.Fatalf("expected field details, got %#v", result.Packages[0].Changes[0].Details)
	}
}
