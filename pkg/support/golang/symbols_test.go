package golang

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

func writeFixture(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{
		"go.mod": "module example.com/dep\n\ngo 1.27.1\n",
		"pkg/pkg.go": `package pkg

import "context"

// Config is a configuration.
type Config struct {
	Name string
	hidden int
}

// Run does work.
func Run(ctx context.Context, n int) (string, error) {
	return "", nil
}

// Method is a method.
func (c *Config) Method(value string) error {
	return nil
}

// MyInterface is an interface.
type MyInterface interface {
	Do(x int) error
}

const Version = "1.0.0"

var Default = Config{Name: "default"}

type Alias = Config

// Box is a generic type.
type Box[T any] struct {
	Value T
}

// Map is a generic function.
func Map[T any](values []T) []T {
	return values
}

func hiddenFunc() {}
`,
		"pkg/windows.go": `//go:build windows

package pkg

func WindowsOnly() {}
`,
		"pkg/ignored_test.go": `package pkg

func TestOnly() {}
`,
	}
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func findSymbol(snapshot *model.Snapshot, key string) *model.Symbol {
	for packageIndex := range snapshot.Packages {
		for symbolIndex := range snapshot.Packages[packageIndex].Symbols {
			symbol := &snapshot.Packages[packageIndex].Symbols[symbolIndex]
			if symbol.Ref.Key() == key {
				return symbol
			}
		}
	}
	return nil
}

func TestExtractSymbols(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root)
	supportImpl := newSupport(nil, nil, "linux", "amd64")
	snapshot, err := supportImpl.ExtractSymbols(context.Background(), &model.Source{
		Component: model.Component{Ecosystem: model.EcosystemGo, Module: "example.com/dep", Version: "v1.0.0"},
		Dir:       root,
	}, support.SnapshotOptions{ModulePath: "example.com/dep", GOOS: "linux", GOARCH: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Hash == "" {
		t.Fatal("expected snapshot hash")
	}

	config := findSymbol(snapshot, "example.com/dep/pkg:Config")
	if config == nil {
		t.Fatal("Config type not found")
	}
	if len(config.Fields) != 1 || config.Fields[0].Name != "Name" {
		t.Fatalf("expected only exported field Name, got %#v", config.Fields)
	}
	if config.Doc == "" {
		t.Fatal("expected doc comment")
	}

	run := findSymbol(snapshot, "example.com/dep/pkg:Run")
	if run == nil || run.Signature != "func(ctx context.Context, n int) (string, error)" {
		t.Fatalf("unexpected Run symbol: %#v", run)
	}
	if run.BodyHash == "" {
		t.Fatal("expected function body hash")
	}

	method := findSymbol(snapshot, "example.com/dep/pkg:Config.Method")
	if method == nil || method.Signature != "func(value string) error" {
		t.Fatalf("unexpected method: %#v", method)
	}

	ifaceMethod := findSymbol(snapshot, "example.com/dep/pkg:MyInterface.Do")
	if ifaceMethod == nil || ifaceMethod.Ref.Kind != model.SymbolInterfaceMethod {
		t.Fatalf("interface method missing: %#v", ifaceMethod)
	}

	if findSymbol(snapshot, "example.com/dep/pkg:WindowsOnly") != nil {
		t.Fatal("windows-only symbol included for linux")
	}
	if findSymbol(snapshot, "example.com/dep/pkg:TestOnly") != nil {
		t.Fatal("test symbol included by default")
	}
	box := findSymbol(snapshot, "example.com/dep/pkg:Box")
	if box == nil || box.TypeParams != "[T any]" {
		t.Fatalf("generic type missing or wrong type params: %#v", box)
	}
	mapFunc := findSymbol(snapshot, "example.com/dep/pkg:Map")
	if mapFunc == nil || mapFunc.Signature != "func[T any](values []T) []T" {
		t.Fatalf("generic function missing or wrong signature: %#v", mapFunc)
	}
	if findSymbol(snapshot, "example.com/dep/pkg:hidden") != nil {
		t.Fatal("unexported field included")
	}
	if findSymbol(snapshot, "example.com/dep/pkg:hiddenFunc") != nil {
		t.Fatal("unexported function included")
	}
}

func TestExtractSymbolsIncludesWindowsBuildTag(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root)
	supportImpl := newSupport(nil, nil, "windows", "amd64")
	snapshot, err := supportImpl.ExtractSymbols(context.Background(), &model.Source{
		Component: model.Component{Ecosystem: model.EcosystemGo, Module: "example.com/dep", Version: "v1.0.0"},
		Dir:       root,
	}, support.SnapshotOptions{ModulePath: "example.com/dep", GOOS: "windows", GOARCH: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	if findSymbol(snapshot, "example.com/dep/pkg:WindowsOnly") == nil {
		t.Fatal("windows-only symbol missing")
	}
}
