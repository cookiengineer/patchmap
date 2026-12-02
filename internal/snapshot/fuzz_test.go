package snapshot

import (
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func FuzzDecode(f *testing.F) {
	fixture := &model.Snapshot{
		SchemaVersion: 1,
		Component:     model.Component{Module: "example.com/dep", Version: "v1.0.0"},
		ModulePath:    "example.com/dep",
		Packages: []model.PackageSnapshot{{
			ImportPath: "example.com/dep/pkg",
			Symbols:    []model.Symbol{{Ref: model.SymbolRef{Package: "example.com/dep/pkg", Name: "Run"}}},
		}},
	}
	valid, err := Encode(fixture)
	if err == nil {
		f.Add(valid)
	}
	f.Add([]byte(""))
	f.Add([]byte("not gzip"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Decode(data)
	})
}
