package usage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzeUsage(t *testing.T) {
	root := t.TempDir()
	depDir := filepath.Join(root, "dep")
	appDir := filepath.Join(root, "app")
	writeFile(t, filepath.Join(depDir, "go.mod"), "module example.com/dep\n\ngo 1.27.1\n")
	writeFile(t, filepath.Join(depDir, "pkg", "pkg.go"), `package pkg

type Config struct {
	Name string
}

func Run() {}

func (c Config) Method() string { return c.Name }

func TestOnlyFunc() {}

type Doer interface {
	Do() string
}
`)
	writeFile(t, filepath.Join(appDir, "go.mod"), "module example.com/app\n\ngo 1.27.1\n\nrequire example.com/dep v0.0.0\n\nreplace example.com/dep => ../dep\n")
	writeFile(t, filepath.Join(appDir, "main.go"), `package main

import "example.com/dep/pkg"

type impl struct{}

func (impl) Do() string { return "done" }

var _ pkg.Doer = impl{}

func main() {
	pkg.Run()
	c := pkg.Config{Name: "hello"}
	_ = c.Method()
	_ = pkg.Config{"unkeyed"}
}
`)
	writeFile(t, filepath.Join(appDir, "main_test.go"), `package main

import "example.com/dep/pkg"

func helper() {
	pkg.TestOnlyFunc()
}
`)

	index, err := New().Analyze(context.Background(), &model.Repository{Dir: appDir, ModulePath: "example.com/app"}, support.UsageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(index.LoadErrors) > 0 {
		t.Fatalf("load errors: %v", index.LoadErrors)
	}
	for _, key := range []string{
		"example.com/dep/pkg:Run",
		"example.com/dep/pkg:Config",
		"example.com/dep/pkg:Config.Name",
		"example.com/dep/pkg:Config.Method",
	} {
		if len(index.Symbols[key]) == 0 {
			t.Errorf("missing usage for %s; index=%#v", key, index.Symbols)
		}
	}
	if len(index.Packages["example.com/app"]) == 0 {
		t.Fatal("expected imported package list")
	}
	if len(index.UnkeyedLiterals["example.com/dep/pkg:Config"]) == 0 {
		t.Fatalf("expected unkeyed literal usage: %#v", index.UnkeyedLiterals)
	}
	if len(index.Implementations["example.com/dep/pkg:Doer"]) == 0 {
		t.Fatalf("expected interface implementation: %#v", index.Implementations)
	}
	if len(index.Symbols["example.com/dep/pkg:TestOnlyFunc"]) != 0 {
		t.Fatalf("test usage included by default: %#v", index.Symbols["example.com/dep/pkg:TestOnlyFunc"])
	}

	withTests, err := New().Analyze(context.Background(), &model.Repository{Dir: appDir, ModulePath: "example.com/app"}, support.UsageOptions{IncludeTests: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(withTests.Symbols["example.com/dep/pkg:TestOnlyFunc"]) == 0 {
		t.Fatalf("test usage missing with IncludeTests: %#v", withTests.Symbols)
	}
}
