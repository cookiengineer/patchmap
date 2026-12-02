package snapshot

import (
	"fmt"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func BenchmarkComputeHash(b *testing.B) {
	fixture := &model.Snapshot{ModulePath: "example.com/dep", Component: model.Component{Version: "v1.0.0"}}
	pkg := model.PackageSnapshot{ImportPath: "example.com/dep/pkg"}
	for index := 0; index < 1000; index++ {
		pkg.Symbols = append(pkg.Symbols, model.Symbol{
			Ref:       model.SymbolRef{Package: "example.com/dep/pkg", Name: fmt.Sprintf("Symbol%d", index), Kind: model.SymbolFunc},
			Signature: "func(int) error",
			BodyHash:  "deadbeef",
		})
	}
	fixture.Packages = []model.PackageSnapshot{pkg}
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, err := ComputeHash(fixture); err != nil {
			b.Fatal(err)
		}
	}
}
