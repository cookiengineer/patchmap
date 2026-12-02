package golang

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestNewPublicOptions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	supportImpl, err := New(Options{
		CacheDir: t.TempDir(),
		GoProxy:  "off",
		Offline:  true,
		GOOS:     "linux",
		GOARCH:   "amd64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if supportImpl.Name() != "go" {
		t.Fatalf("unexpected name: %s", supportImpl.Name())
	}
	detected, err := supportImpl.Detect(context.Background(), dir)
	if err != nil || !detected {
		t.Fatalf("Detect() = %t, %v", detected, err)
	}
}
