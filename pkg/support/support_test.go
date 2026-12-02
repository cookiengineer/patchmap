package support

import (
	"context"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

type fakeEcosystem struct{ name model.Ecosystem }

func (f fakeEcosystem) Name() model.Ecosystem                                     { return f.name }
func (f fakeEcosystem) Detect(context.Context, string) (bool, error)              { return true, nil }
func (f fakeEcosystem) GenerateSBOM(context.Context, Target) (*model.SBOM, error) { return nil, nil }
func (f fakeEcosystem) ListReleases(context.Context, model.Component) ([]model.Release, error) {
	return nil, nil
}
func (f fakeEcosystem) FetchSource(context.Context, model.Release) (*model.Source, error) {
	return nil, nil
}
func (f fakeEcosystem) ExtractSymbols(context.Context, *model.Source, SnapshotOptions) (*model.Snapshot, error) {
	return nil, nil
}
func (f fakeEcosystem) AnalyzeUsage(context.Context, *model.Repository, UsageOptions) (*model.UsageIndex, error) {
	return nil, nil
}

func TestRegistry(t *testing.T) {
	registry := NewRegistry()
	implementation := fakeEcosystem{name: model.EcosystemGo}
	registry.Register(implementation)
	got, ok := registry.Get(model.EcosystemGo)
	if !ok || got.Name() != model.EcosystemGo {
		t.Fatalf("registry lookup failed: %#v, %t", got, ok)
	}
	if names := registry.Names(); len(names) != 1 || names[0] != model.EcosystemGo {
		t.Fatalf("unexpected names: %#v", names)
	}
	if _, ok := registry.Get(model.EcosystemJava); ok {
		t.Fatal("unexpected Java implementation")
	}
}
