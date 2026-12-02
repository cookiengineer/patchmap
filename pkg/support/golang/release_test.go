package golang

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/internal/registry/goproxy"
	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestListReleasesRetractionsAndFetchSource(t *testing.T) {
	sourceDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sourceDir, "go.mod"), []byte("module example.com/dep\n\ngo 1.27.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sourceDir, "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "pkg", "pkg.go"), []byte("package pkg\n\nfunc Run() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var zipBuffer bytes.Buffer
	if err := modzip.CreateFromDir(&zipBuffer, module.Version{Path: "example.com/dep", Version: "v1.0.0"}, sourceDir); err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/example.com/dep/@v/list":
			_, _ = writer.Write([]byte("v1.0.0\nv1.1.0\n"))
		case "/example.com/dep/@v/v1.1.0.mod":
			_, _ = writer.Write([]byte("module example.com/dep\n\ngo 1.27.1\n\nretract v1.1.0\n"))
		case "/example.com/dep/@v/v1.0.0.zip":
			_, _ = writer.Write(zipBuffer.Bytes())
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proxy := goproxy.New(server.URL, store, false)
	supportImpl := newSupport(store, proxy, "linux", "amd64")

	releases, err := supportImpl.ListReleases(context.Background(), model.Component{Module: "example.com/dep", Version: "v1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if len(releases) != 2 || !releases[1].Retracted {
		t.Fatalf("retraction not applied: %#v", releases)
	}

	source, err := supportImpl.FetchSource(context.Background(), model.Release{Module: "example.com/dep", Version: "v1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(source.Dir, "pkg", "pkg.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("func Run()")) {
		t.Fatalf("unexpected source: %s", data)
	}
	if err := VerifySourceHash(source, ""); err != nil {
		t.Fatal(err)
	}
	expected, err := dirhash.HashDir(source.Dir, "example.com/dep@v1.0.0", dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySourceHash(source, expected); err != nil {
		t.Fatal(err)
	}
	if err := VerifySourceHash(source, "deadbeef"); err == nil {
		t.Fatal("expected hash mismatch")
	}
}
