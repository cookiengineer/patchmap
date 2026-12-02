// Package snapshot encodes and hashes API snapshots deterministically.
package snapshot

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Canonicalize sorts snapshots into a deterministic order and computes the hash.
func Canonicalize(snapshot *model.Snapshot) {
	if snapshot == nil {
		return
	}
	sort.Slice(snapshot.Packages, func(i, j int) bool {
		return snapshot.Packages[i].ImportPath < snapshot.Packages[j].ImportPath
	})
	for packageIndex := range snapshot.Packages {
		pkg := &snapshot.Packages[packageIndex]
		sort.Strings(pkg.Files)
		sort.Slice(pkg.Symbols, func(i, j int) bool {
			return pkg.Symbols[i].Ref.Key() < pkg.Symbols[j].Ref.Key()
		})
		for symbolIndex := range pkg.Symbols {
			symbol := &pkg.Symbols[symbolIndex]
			sort.Slice(symbol.Fields, func(i, j int) bool {
				return symbol.Fields[i].Name < symbol.Fields[j].Name
			})
			sort.Strings(symbol.Embeds)
		}
	}
}

// ComputeHash returns the SHA-256 of the canonical JSON representation.
func ComputeHash(snapshot *model.Snapshot) (string, error) {
	if snapshot == nil {
		return "", fmt.Errorf("nil snapshot")
	}
	Canonicalize(snapshot)
	copy := *snapshot
	copy.Hash = ""
	data, err := json.Marshal(copy)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Encode canonicalises, hashes, and gzip-compresses a snapshot.
func Encode(snapshot *model.Snapshot) ([]byte, error) {
	hash, err := ComputeHash(snapshot)
	if err != nil {
		return nil, err
	}
	snapshot.Hash = hash
	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(data); err != nil {
		writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// Decode decompresses and decodes a snapshot.
func Decode(data []byte) (*model.Snapshot, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	decoded, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	var snapshot model.Snapshot
	if err := json.Unmarshal(decoded, &snapshot); err != nil {
		return nil, err
	}
	return &snapshot, nil
}
