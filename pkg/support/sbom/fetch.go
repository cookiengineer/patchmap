package sbom

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cookiengineer/patchmap/internal/cache"
)

// ErrOfflineFetch indicates that offline mode is enabled and no cached copy
// exists for a URL.
var ErrOfflineFetch = errors.New("offline mode: URL is not cached")

// Fetcher downloads and caches HTTP resources used by ecosystem adapters.
type Fetcher struct {
	Client   *http.Client
	Cache    *cache.Store
	Offline  bool
	MaxBytes int64
}

// NewFetcher creates a fetcher with conservative defaults.
func NewFetcher(store *cache.Store, offline bool, maxBytes int64) *Fetcher {
	if maxBytes <= 0 {
		maxBytes = 512 << 20
	}
	return &Fetcher{
		Client:   &http.Client{Timeout: 2 * time.Minute},
		Cache:    store,
		Offline:  offline,
		MaxBytes: maxBytes,
	}
}

// Get returns a cached or downloaded resource. A positive ttl makes the cache
// entry expire; ttl <= 0 keeps immutable content forever.
func (f *Fetcher) Get(ctx context.Context, rawURL string, ttl time.Duration, parts ...string) ([]byte, error) {
	parts = append([]string{"http"}, parts...)
	if f.Cache != nil {
		if data, err := f.Cache.ReadFile(parts...); err == nil {
			if ttl <= 0 || cachedFresh(f.Cache, parts, ttl) {
				return data, nil
			}
		}
	}
	if f.Offline {
		return nil, ErrOfflineFetch
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "patchmap/0.1")
	response, err := f.Client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("GET %s returned %s: %s", rawURL, response.Status, strings.TrimSpace(string(body)))
	}
	limit := f.MaxBytes
	if limit <= 0 {
		limit = 512 << 20
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("GET %s exceeded %d bytes", rawURL, limit)
	}
	if f.Cache != nil {
		_ = f.Cache.WriteFile(data, parts...)
	}
	return data, nil
}

// GetJSON downloads and decodes JSON into target.
func (f *Fetcher) GetJSON(ctx context.Context, rawURL string, target any, ttl time.Duration, parts ...string) error {
	data, err := f.Get(ctx, rawURL, ttl, parts...)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func cachedFresh(store *cache.Store, parts []string, ttl time.Duration) bool {
	path, err := store.Path(parts...)
	if err != nil {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return time.Since(info.ModTime()) < ttl
}
