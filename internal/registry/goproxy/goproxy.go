// Package goproxy implements the subset of the Go module proxy protocol patchmap needs.
package goproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/pkg/model"
)

var (
	// ErrNotFound indicates that the proxy does not have the requested object.
	ErrNotFound = errors.New("module proxy: not found")
	// ErrOffline indicates that offline mode is enabled and the object is not cached.
	ErrOffline = errors.New("offline mode: object is not cached")
)

// Client talks to one Go module proxy.
type Client struct {
	BaseURL    string
	HTTP       *http.Client
	Cache      *cache.Store
	Offline    bool
	MaxBytes   int64
	ReleaseTTL time.Duration
}

type cachedReleases struct {
	FetchedAt time.Time       `json:"fetched_at"`
	Releases  []model.Release `json:"releases"`
}

// ParseProxyURL picks the first HTTP(S) proxy from a GOPROXY-style list.
func ParseProxyURL(value string) (string, error) {
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" || entry == "direct" || entry == "off" {
			continue
		}
		if strings.HasPrefix(entry, "file://") {
			return "", fmt.Errorf("file:// GOPROXY entries are not supported: %s", entry)
		}
		parsed, err := url.Parse(entry)
		if err != nil {
			return "", err
		}
		if parsed.Scheme == "http" || parsed.Scheme == "https" {
			return strings.TrimRight(entry, "/"), nil
		}
	}
	return "", errors.New("GOPROXY has no supported HTTP(S) entry")
}

// New creates a proxy client.
func New(baseURL string, store *cache.Store, offline bool) *Client {
	if baseURL == "" {
		baseURL = "https://proxy.golang.org"
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTP:       &http.Client{Timeout: 60 * time.Second},
		Cache:      store,
		Offline:    offline,
		MaxBytes:   512 << 20,
		ReleaseTTL: time.Hour,
	}
}

// ListReleases returns sorted, valid versions for a module.
func (c *Client) ListReleases(ctx context.Context, modulePath string) ([]model.Release, error) {
	escaped, err := module.EscapePath(modulePath)
	if err != nil {
		return nil, err
	}
	cacheKey := escaped + ".json"
	if c.Cache != nil {
		var cached cachedReleases
		if err := c.Cache.ReadJSON([]string{"releases", cacheKey}, &cached); err == nil {
			if c.Offline || time.Since(cached.FetchedAt) < c.ReleaseTTL {
				return cached.Releases, nil
			}
		}
	}
	if c.Offline {
		return nil, ErrOffline
	}

	body, err := c.get(ctx, escaped+"/@v/list", 8<<20)
	if err != nil {
		return nil, err
	}
	releases := make([]model.Release, 0)
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(body), "\n") {
		version := strings.TrimSpace(line)
		if version == "" || !semver.IsValid(version) || seen[version] {
			continue
		}
		seen[version] = true
		releases = append(releases, model.Release{
			Module:     modulePath,
			Version:    version,
			Prerelease: semver.Prerelease(version) != "",
			Pseudo:     module.IsPseudoVersion(version),
		})
	}
	sort.Slice(releases, func(i, j int) bool {
		return semver.Compare(releases[i].Version, releases[j].Version) < 0
	})
	if c.Cache != nil {
		_ = c.Cache.WriteJSON(cachedReleases{FetchedAt: time.Now().UTC(), Releases: releases}, "releases", cacheKey)
	}
	return releases, nil
}

// Info returns the proxy's .info document.
func (c *Client) Info(ctx context.Context, modulePath, version string) ([]byte, error) {
	escapedModule, err := module.EscapePath(modulePath)
	if err != nil {
		return nil, err
	}
	escapedVersion, err := module.EscapeVersion(version)
	if err != nil {
		return nil, err
	}
	parts := []string{"modules", escapedModule, "@v", escapedVersion + ".info"}
	if data, err := c.Cache.ReadFile(parts...); err == nil {
		return data, nil
	}
	if c.Offline {
		return nil, ErrOffline
	}
	data, err := c.get(ctx, escapedModule+"/@v/"+escapedVersion+".info", 1<<20)
	if err != nil {
		return nil, err
	}
	_ = c.Cache.WriteFile(data, parts...)
	return data, nil
}

// Mod returns the module's go.mod file.
func (c *Client) Mod(ctx context.Context, modulePath, version string) ([]byte, error) {
	escapedModule, err := module.EscapePath(modulePath)
	if err != nil {
		return nil, err
	}
	escapedVersion, err := module.EscapeVersion(version)
	if err != nil {
		return nil, err
	}
	parts := []string{"modules", escapedModule, "@v", escapedVersion + ".mod"}
	if data, err := c.Cache.ReadFile(parts...); err == nil {
		return data, nil
	}
	if c.Offline {
		return nil, ErrOffline
	}
	data, err := c.get(ctx, escapedModule+"/@v/"+escapedVersion+".mod", 16<<20)
	if err != nil {
		return nil, err
	}
	_ = c.Cache.WriteFile(data, parts...)
	return data, nil
}

// Zip downloads and caches a module zip, returning its local path.
func (c *Client) Zip(ctx context.Context, modulePath, version string) (string, error) {
	escapedModule, err := module.EscapePath(modulePath)
	if err != nil {
		return "", err
	}
	escapedVersion, err := module.EscapeVersion(version)
	if err != nil {
		return "", err
	}
	parts := []string{"modules", escapedModule, "@v", escapedVersion + ".zip"}
	path, err := c.Cache.Path(parts...)
	if err != nil {
		return "", err
	}
	if c.Cache.Exists(parts...) {
		return path, nil
	}
	unlock := c.Cache.Lock(path)
	defer unlock()
	if c.Cache.Exists(parts...) {
		return path, nil
	}
	if c.Offline {
		return "", ErrOffline
	}
	data, err := c.get(ctx, escapedModule+"/@v/"+escapedVersion+".zip", c.MaxBytes)
	if err != nil {
		return "", err
	}
	if err := c.Cache.WriteFile(data, parts...); err != nil {
		return "", err
	}
	return path, nil
}

func (c *Client) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "patchmap/0.1")
	response, err := c.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return nil, ErrNotFound
	default:
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("proxy returned %s: %s", response.Status, strings.TrimSpace(string(body)))
	}

	reader := io.Reader(response.Body)
	if limit > 0 {
		reader = io.LimitReader(response.Body, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, fmt.Errorf("proxy response exceeds %d bytes", limit)
	}
	return data, nil
}

// CachedInfo is a helper for tests and diagnostics.
func (c *Client) CachedInfo(modulePath, version string) ([]byte, error) {
	escapedModule, err := module.EscapePath(modulePath)
	if err != nil {
		return nil, err
	}
	escapedVersion, err := module.EscapeVersion(version)
	if err != nil {
		return nil, err
	}
	return c.Cache.ReadFile("modules", escapedModule, "@v", escapedVersion+".info")
}
