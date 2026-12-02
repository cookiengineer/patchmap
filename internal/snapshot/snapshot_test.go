package snapshot

import (
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestDeterministicHashAndEncoding(t *testing.T) {
	left := &model.Snapshot{
		SchemaVersion: 1,
		Component:     model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		ModulePath:    "example.com/dep",
		Packages: []model.PackageSnapshot{{
			ImportPath: "example.com/dep/b",
			Symbols: []model.Symbol{
				{Ref: model.SymbolRef{Package: "example.com/dep/b", Name: "Z", Kind: model.SymbolFunc}},
				{Ref: model.SymbolRef{Package: "example.com/dep/b", Name: "A", Kind: model.SymbolFunc}},
			},
		}, {
			ImportPath: "example.com/dep/a",
		}},
	}
	right := &model.Snapshot{
		SchemaVersion: 1,
		Component:     model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		ModulePath:    "example.com/dep",
		Packages: []model.PackageSnapshot{{
			ImportPath: "example.com/dep/a",
		}, {
			ImportPath: "example.com/dep/b",
			Symbols: []model.Symbol{
				{Ref: model.SymbolRef{Package: "example.com/dep/b", Name: "A", Kind: model.SymbolFunc}},
				{Ref: model.SymbolRef{Package: "example.com/dep/b", Name: "Z", Kind: model.SymbolFunc}},
			},
		}},
	}
	leftHash, err := ComputeHash(left)
	if err != nil {
		t.Fatal(err)
	}
	rightHash, err := ComputeHash(right)
	if err != nil {
		t.Fatal(err)
	}
	if leftHash != rightHash {
		t.Fatalf("hashes differ: %s vs %s", leftHash, rightHash)
	}

	encoded, err := Encode(left)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Hash == "" || decoded.Packages[0].ImportPath != "example.com/dep/a" {
		t.Fatalf("unexpected decoded snapshot: %#v", decoded)
	}
}
