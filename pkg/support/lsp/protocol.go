// Package lsp implements a small Language Server Protocol client and language
// profiles used by patchmap.
package lsp

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// Position is a zero-based LSP position.
type Position struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

// Range is a half-open source range.
type Range struct {
	Start Position `json:"start"`
	End   Position `json:"end"`
}

// Location is a file URI plus range.
type Location struct {
	URI   string `json:"uri"`
	Range Range  `json:"range"`
}

// TextDocumentIdentifier identifies a document by URI.
type TextDocumentIdentifier struct {
	URI string `json:"uri"`
}

// VersionedTextDocumentIdentifier adds a document version.
type VersionedTextDocumentIdentifier struct {
	URI     string `json:"uri"`
	Version int    `json:"version"`
}

// DocumentSymbol is the hierarchical document-symbol response.
type DocumentSymbol struct {
	Name           string           `json:"name"`
	Detail         string           `json:"detail,omitempty"`
	Kind           int              `json:"kind"`
	Tags           []int            `json:"tags,omitempty"`
	Deprecated     bool             `json:"deprecated,omitempty"`
	Range          Range            `json:"range"`
	SelectionRange Range            `json:"selectionRange"`
	Children       []DocumentSymbol `json:"children,omitempty"`
}

// SymbolInformation is the flat symbol response.
type SymbolInformation struct {
	Name          string   `json:"name"`
	Kind          int      `json:"kind"`
	Tags          []int    `json:"tags,omitempty"`
	Deprecated    bool     `json:"deprecated,omitempty"`
	Location      Location `json:"location"`
	ContainerName string   `json:"containerName,omitempty"`
}

// SymbolKind values defined by LSP 3.17.
const (
	SymbolKindFile          = 1
	SymbolKindModule        = 2
	SymbolKindNamespace     = 3
	SymbolKindPackage       = 4
	SymbolKindClass         = 5
	SymbolKindMethod        = 6
	SymbolKindProperty      = 7
	SymbolKindField         = 8
	SymbolKindConstructor   = 9
	SymbolKindEnum          = 10
	SymbolKindInterface     = 11
	SymbolKindFunction      = 12
	SymbolKindVariable      = 13
	SymbolKindConstant      = 14
	SymbolKindString        = 15
	SymbolKindNumber        = 16
	SymbolKindBoolean       = 17
	SymbolKindArray         = 18
	SymbolKindObject        = 19
	SymbolKindKey           = 20
	SymbolKindNull          = 21
	SymbolKindEnumMember    = 22
	SymbolKindStruct        = 23
	SymbolKindEvent         = 24
	SymbolKindOperator      = 25
	SymbolKindTypeParameter = 26
)

// MarkupContent is hover content.
type MarkupContent struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Hover is a hover response.
type Hover struct {
	Contents json.RawMessage `json:"contents"`
	Range    *Range          `json:"range,omitempty"`
}

// Text returns hover contents as plain text.
func (h Hover) Text() string {
	if len(h.Contents) == 0 {
		return ""
	}
	var value string
	if err := json.Unmarshal(h.Contents, &value); err == nil {
		return value
	}
	var markup MarkupContent
	if err := json.Unmarshal(h.Contents, &markup); err == nil && markup.Value != "" {
		return markup.Value
	}
	var values []json.RawMessage
	if err := json.Unmarshal(h.Contents, &values); err == nil {
		parts := make([]string, 0, len(values))
		for _, raw := range values {
			var part string
			if err := json.Unmarshal(raw, &part); err == nil {
				parts = append(parts, part)
				continue
			}
			if err := json.Unmarshal(raw, &markup); err == nil {
				parts = append(parts, markup.Value)
			}
		}
		return strings.Join(parts, "\n")
	}
	return string(h.Contents)
}

// ReferenceContext controls reference inclusion.
type ReferenceContext struct {
	IncludeDeclaration bool `json:"includeDeclaration"`
}

// ReferenceParams is the textDocument/references payload.
type ReferenceParams struct {
	TextDocument TextDocumentIdentifier `json:"textDocument"`
	Position     Position               `json:"position"`
	Context      ReferenceContext       `json:"context"`
}

// WorkspaceFolder is one LSP workspace folder.
type WorkspaceFolder struct {
	URI  string `json:"uri"`
	Name string `json:"name"`
}

// TextDocumentItem is a didOpen payload.
type TextDocumentItem struct {
	URI        string `json:"uri"`
	LanguageID string `json:"languageId"`
	Version    int    `json:"version"`
	Text       string `json:"text"`
}

// DidOpenParams is the textDocument/didOpen payload.
type DidOpenParams struct {
	TextDocument TextDocumentItem `json:"textDocument"`
}

// DidCloseParams is the textDocument/didClose payload.
type DidCloseParams struct {
	TextDocument TextDocumentIdentifier `json:"textDocument"`
}

// ContentChange is one didChange content change.
type ContentChange struct {
	Text string `json:"text"`
}

// DidChangeParams is the textDocument/didChange payload.
type DidChangeParams struct {
	TextDocument   VersionedTextDocumentIdentifier `json:"textDocument"`
	ContentChanges []ContentChange                 `json:"contentChanges"`
}

// WorkspaceSymbolParams is the workspace/symbol payload.
type WorkspaceSymbolParams struct {
	Query string `json:"query"`
}

// ServerCapabilities is the subset of capabilities patchmap inspects.
type ServerCapabilities struct {
	DocumentSymbolProvider  json.RawMessage `json:"documentSymbolProvider,omitempty"`
	HoverProvider           json.RawMessage `json:"hoverProvider,omitempty"`
	ReferencesProvider      json.RawMessage `json:"referencesProvider,omitempty"`
	DefinitionProvider      json.RawMessage `json:"definitionProvider,omitempty"`
	ImplementationProvider  json.RawMessage `json:"implementationProvider,omitempty"`
	CallHierarchyProvider   json.RawMessage `json:"callHierarchyProvider,omitempty"`
	TypeHierarchyProvider   json.RawMessage `json:"typeHierarchyProvider,omitempty"`
	WorkspaceSymbolProvider json.RawMessage `json:"workspaceSymbolProvider,omitempty"`
}

// Supports reports whether a capability is advertised.
func capabilityEnabled(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var enabled bool
	if err := json.Unmarshal(raw, &enabled); err == nil {
		return enabled
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err == nil {
		return object != nil
	}
	return false
}

// HasDocumentSymbols reports documentSymbol support.
func (c ServerCapabilities) HasDocumentSymbols() bool {
	return capabilityEnabled(c.DocumentSymbolProvider)
}

// HasHover reports hover support.
func (c ServerCapabilities) HasHover() bool { return capabilityEnabled(c.HoverProvider) }

// HasReferences reports references support.
func (c ServerCapabilities) HasReferences() bool { return capabilityEnabled(c.ReferencesProvider) }

// HasDefinition reports definition support.
func (c ServerCapabilities) HasDefinition() bool { return capabilityEnabled(c.DefinitionProvider) }

// HasWorkspaceSymbols reports workspace/symbol support.
func (c ServerCapabilities) HasWorkspaceSymbols() bool {
	return capabilityEnabled(c.WorkspaceSymbolProvider)
}

// InitializeParams is the initialize request payload.
type InitializeParams struct {
	ProcessID             *int              `json:"processId"`
	ClientInfo            *ClientInfo       `json:"clientInfo,omitempty"`
	RootPath              string            `json:"rootPath,omitempty"`
	RootURI               string            `json:"rootUri"`
	Capabilities          map[string]any    `json:"capabilities"`
	InitializationOptions json.RawMessage   `json:"initializationOptions,omitempty"`
	WorkspaceFolders      []WorkspaceFolder `json:"workspaceFolders,omitempty"`
	Trace                 string            `json:"trace,omitempty"`
}

// ClientInfo identifies patchmap to the server.
type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// InitializeResult is the initialize response.
type InitializeResult struct {
	Capabilities ServerCapabilities `json:"capabilities"`
	ServerInfo   *ServerInfo        `json:"serverInfo,omitempty"`
}

// ServerInfo describes the language server.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// PathToURI converts an absolute or relative file path to a file URI.
func PathToURI(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return (&url.URL{Scheme: "file", Path: filepath.ToSlash(absolute)}).String(), nil
}

// URIToPath converts a file URI to a local path.
func URIToPath(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", err
	}
	if parsed.Scheme != "file" {
		return "", fmt.Errorf("unsupported URI scheme %q", parsed.Scheme)
	}
	path := parsed.Path
	if path == "" {
		path = parsed.Opaque
	}
	if path == "" {
		return "", fmt.Errorf("empty file URI path")
	}
	if filepath.Separator == '\\' && strings.HasPrefix(path, "/") && len(path) >= 3 && path[2] == ':' {
		path = path[1:]
	}
	return filepath.FromSlash(path), nil
}
