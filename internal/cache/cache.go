// Package cache implements patchmap's filesystem-backed cache.
package cache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ErrNotFound is returned when a cache entry does not exist.
var ErrNotFound = errors.New("cache entry not found")

// Store is a filesystem cache rooted at a single directory.
type Store struct {
	root  string
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// New creates a cache store and ensures the root directory exists.
func New(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("cache directory must not be empty")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create cache directory: %w", err)
	}
	return &Store{root: root, locks: make(map[string]*sync.Mutex)}, nil
}

// Root returns the cache root.
func (s *Store) Root() string {
	return s.root
}

// Path joins cache path elements and prevents escapes from the cache root.
func (s *Store) Path(parts ...string) (string, error) {
	for _, part := range parts {
		if part == "" {
			return "", errors.New("empty cache path element")
		}
		if filepath.IsAbs(part) || part == ".." || strings.Contains(part, string(filepath.Separator)+".."+string(filepath.Separator)) {
			return "", fmt.Errorf("unsafe cache path element %q", part)
		}
	}
	path := filepath.Join(append([]string{s.root}, parts...)...)
	rel, err := filepath.Rel(s.root, path)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("cache path escapes root: %q", path)
	}
	return path, nil
}

// Lock serialises work for a cache key.
func (s *Store) Lock(key string) func() {
	s.mu.Lock()
	lock, ok := s.locks[key]
	if !ok {
		lock = &sync.Mutex{}
		s.locks[key] = lock
	}
	s.mu.Unlock()

	lock.Lock()
	return lock.Unlock
}

// Exists reports whether a cache entry exists.
func (s *Store) Exists(parts ...string) bool {
	path, err := s.Path(parts...)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

// ReadFile reads a cache entry.
func (s *Store) ReadFile(parts ...string) ([]byte, error) {
	path, err := s.Path(parts...)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return data, err
}

// WriteFile atomically writes a cache entry.
func (s *Store) WriteFile(data []byte, parts ...string) error {
	path, err := s.Path(parts...)
	if err != nil {
		return err
	}
	return WriteAtomic(path, data)
}

// WriteFileIfMissing writes a cache entry unless it already exists.
func (s *Store) WriteFileIfMissing(data []byte, parts ...string) error {
	path, err := s.Path(parts...)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return WriteAtomic(path, data)
}

// ReadJSON decodes a JSON cache entry.
func (s *Store) ReadJSON(parts []string, value any) error {
	data, err := s.ReadFile(parts...)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

// WriteJSON encodes a JSON cache entry atomically.
func (s *Store) WriteJSON(value any, parts ...string) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return s.WriteFile(data, parts...)
}

// Remove deletes a cache entry.
func (s *Store) Remove(parts ...string) error {
	path, err := s.Path(parts...)
	if err != nil {
		return err
	}
	err = os.RemoveAll(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// TempDir creates a temporary directory below the cache root.
func (s *Store) TempDir(parts ...string) (string, error) {
	base, err := s.Path(parts...)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, "tmp-")
}

// WriteAtomic writes data to path using a temporary file and rename.
func WriteAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)

	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
