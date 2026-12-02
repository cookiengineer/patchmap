package sbom

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func makeTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&buffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for name, contents := range files {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(contents))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write([]byte(contents)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestExtractTarGzBytes(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "out")
	root, err := ExtractTarGzBytes(makeTarGz(t, map[string]string{
		"package-1.0.0/Cargo.toml": "hello",
		"package-1.0.0/src/lib.rs": "pub fn hello() {}",
	}), dest)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(root) != "package-1.0.0" {
		t.Fatalf("unexpected root: %s", root)
	}
	data, err := os.ReadFile(filepath.Join(root, "src", "lib.rs"))
	if err != nil || string(data) != "pub fn hello() {}" {
		t.Fatalf("extracted file mismatch: %q %v", data, err)
	}
}

func TestExtractZipBytes(t *testing.T) {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	file, err := writer.Create("package-1.0.0/README.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "out")
	root, err := ExtractZipBytes(buffer.Bytes(), dest)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil || string(data) != "hello" {
		t.Fatalf("extracted file mismatch: %q %v", data, err)
	}
}

func TestExtractRejectsPathTraversal(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "out")
	if _, err := ExtractTarGzBytes(makeTarGz(t, map[string]string{"../escape": "bad"}), dest); err == nil {
		t.Fatal("expected path traversal error")
	}
}
