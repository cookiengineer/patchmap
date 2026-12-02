package sbom

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ExtractTarGzBytes extracts a gzip-compressed tar archive into dest and
// returns the package root.
func ExtractTarGzBytes(data []byte, dest string) (string, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	defer reader.Close()
	if err := extractTar(reader, dest); err != nil {
		return "", err
	}
	return SingleRoot(dest), nil
}

// ExtractZipBytes extracts a zip archive into dest and returns the package root.
func ExtractZipBytes(data []byte, dest string) (string, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", err
	}
	if err := prepareDestination(dest); err != nil {
		return "", err
	}
	for _, entry := range reader.File {
		name := path.Clean(strings.TrimPrefix(entry.Name, "/"))
		if name == "." || name == "" {
			continue
		}
		if strings.HasPrefix(name, "../") || name == ".." {
			return "", fmt.Errorf("unsafe archive path %q", entry.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		if !inside(dest, target) {
			return "", fmt.Errorf("archive path escapes destination: %q", entry.Name)
		}
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return "", err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return "", err
		}
		source, err := entry.Open()
		if err != nil {
			return "", err
		}
		file, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			source.Close()
			return "", err
		}
		_, copyErr := io.Copy(file, source)
		closeErr := file.Close()
		source.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
	}
	return SingleRoot(dest), nil
}

// ExtractGemBytes extracts a Ruby .gem archive. The outer tar contains a
// data.tar.gz member, which is extracted as the source tree.
func ExtractGemBytes(data []byte, dest string) (string, error) {
	outer := tar.NewReader(bytes.NewReader(data))
	for {
		header, err := outer.Next()
		if err == io.EOF {
			return "", fmt.Errorf("gem archive has no data.tar.gz member")
		}
		if err != nil {
			return "", err
		}
		name := path.Clean(strings.TrimPrefix(header.Name, "/"))
		if name != "data.tar.gz" {
			continue
		}
		inner, err := io.ReadAll(outer)
		if err != nil {
			return "", err
		}
		return ExtractTarGzBytes(inner, dest)
	}
}

func extractTar(reader io.Reader, dest string) error {
	if err := prepareDestination(dest); err != nil {
		return err
	}
	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimPrefix(header.Name, "/"))
		if name == "." || name == "" {
			continue
		}
		if strings.HasPrefix(name, "../") || name == ".." {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		if !inside(dest, target) {
			return fmt.Errorf("archive path escapes destination: %q", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(file, archive)
			closeErr := file.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeSymlink, tar.TypeLink:
			// Source packages occasionally contain links. Skip them rather
			// than creating paths that could escape the extraction root.
			continue
		}
	}
}

// SingleRoot returns the only top-level directory when an archive has exactly
// one, otherwise dest itself.
func SingleRoot(dest string) string {
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		return dest
	}
	return filepath.Join(dest, entries[0].Name())
}

func prepareDestination(dest string) error {
	if dest == "" {
		return fmt.Errorf("empty extraction destination")
	}
	if err := os.RemoveAll(dest); err != nil {
		return err
	}
	return os.MkdirAll(dest, 0o700)
}

func inside(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
