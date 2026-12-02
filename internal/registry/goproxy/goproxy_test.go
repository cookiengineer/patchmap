package goproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cookiengineer/patchmap/internal/cache"
)

func TestListReleasesAndMod(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/github.com/!upper/dep/@v/list":
			_, _ = writer.Write([]byte("v1.0.0\nv1.2.0\nv1.1.0\nnot-a-version\n"))
		case "/github.com/!upper/dep/@v/v1.2.0.mod":
			_, _ = writer.Write([]byte("module github.com/Upper/dep\n\ngo 1.27.1\n"))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := New(server.URL, store, false)
	releases, err := client.ListReleases(context.Background(), "github.com/Upper/dep")
	if err != nil {
		t.Fatal(err)
	}
	if len(releases) != 3 {
		t.Fatalf("unexpected releases: %#v", releases)
	}
	if releases[0].Version != "v1.0.0" || releases[2].Version != "v1.2.0" {
		t.Fatalf("releases not sorted: %#v", releases)
	}
	if releases[1].Prerelease {
		t.Fatal("stable release marked prerelease")
	}

	mod, err := client.Mod(context.Background(), "github.com/Upper/dep", "v1.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if string(mod) == "" {
		t.Fatal("empty mod file")
	}

	// Second call must be served from cache.
	client.BaseURL = "http://127.0.0.1:1"
	if _, err := client.ListReleases(context.Background(), "github.com/Upper/dep"); err != nil {
		t.Fatalf("cached release list failed: %v", err)
	}
}

func TestOfflineRequiresCache(t *testing.T) {
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := New("http://127.0.0.1:1", store, true)
	_, err = client.ListReleases(context.Background(), "example.com/dep")
	if err != ErrOffline {
		t.Fatalf("expected ErrOffline, got %v", err)
	}
}

func TestParseProxyURL(t *testing.T) {
	got, err := ParseProxyURL("https://proxy.golang.org,direct")
	if err != nil || got != "https://proxy.golang.org" {
		t.Fatalf("ParseProxyURL() = %q, %v", got, err)
	}
	if _, err := ParseProxyURL("off"); err == nil {
		t.Fatal("expected error for off")
	}
}
