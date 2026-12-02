package diff

import (
	"fmt"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func BenchmarkCompare(b *testing.B) {
	before := &model.Snapshot{ModulePath: "example.com/dep", Component: model.Component{Version: "v1.0.0"}}
	after := &model.Snapshot{ModulePath: "example.com/dep", Component: model.Component{Version: "v1.1.0"}}
	beforePkg := model.PackageSnapshot{ImportPath: "example.com/dep/pkg"}
	afterPkg := model.PackageSnapshot{ImportPath: "example.com/dep/pkg"}
	for index := 0; index < 1000; index++ {
		name := fmt.Sprintf("Symbol%d", index)
		ref := model.SymbolRef{Package: "example.com/dep/pkg", Name: name, Kind: model.SymbolFunc}
		beforePkg.Symbols = append(beforePkg.Symbols, model.Symbol{Ref: ref, Signature: "func(int) error"})
		signature := "func(int) error"
		if index%10 == 0 {
			signature = "func(string) error"
		}
		afterPkg.Symbols = append(afterPkg.Symbols, model.Symbol{Ref: ref, Signature: signature})
	}
	before.Packages = []model.PackageSnapshot{beforePkg}
	after.Packages = []model.PackageSnapshot{afterPkg}
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		_ = Compare(before, after)
	}
}
