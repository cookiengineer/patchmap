package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

type fakeSession struct {
	client *Client
}

func (s *fakeSession) LSP() *Client                { return s.client }
func (s *fakeSession) Close(context.Context) error { return s.client.Close() }

type fakeServer struct {
	t             *testing.T
	conn          net.Conn
	documents     []DocumentSymbol
	hover         string
	references    []Location
	workspaceSyms []SymbolInformation
}

func startFakeServer(t *testing.T) (*Client, *fakeServer) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	client := NewClient(clientConn)
	server := &fakeServer{
		t:    t,
		conn: serverConn,
		documents: []DocumentSymbol{{
			Name:           "Foo",
			Kind:           SymbolKindClass,
			Range:          Range{Start: Position{Line: 0, Character: 0}, End: Position{Line: 5, Character: 0}},
			SelectionRange: Range{Start: Position{Line: 0, Character: 6}, End: Position{Line: 0, Character: 9}},
			Children: []DocumentSymbol{{
				Name:           "bar",
				Kind:           SymbolKindMethod,
				Range:          Range{Start: Position{Line: 1, Character: 2}, End: Position{Line: 3, Character: 3}},
				SelectionRange: Range{Start: Position{Line: 1, Character: 6}, End: Position{Line: 1, Character: 9}},
			}},
		}},
		hover: "```typescript\n(method) Foo.bar(x: string): void\n```",
		references: []Location{{
			URI:   "",
			Range: Range{Start: Position{Line: 4, Character: 2}, End: Position{Line: 4, Character: 5}},
		}},
	}
	go server.run()
	t.Cleanup(func() {
		_ = client.Close()
		_ = serverConn.Close()
	})
	return client, server
}

func (s *fakeServer) run() {
	reader := bufio.NewReader(s.conn)
	for {
		envelope, err := readTestEnvelope(reader)
		if err != nil {
			return
		}
		switch envelope.Method {
		case "initialize":
			s.respond(envelope.ID, map[string]any{
				"capabilities": map[string]any{
					"documentSymbolProvider":  true,
					"hoverProvider":           true,
					"referencesProvider":      true,
					"workspaceSymbolProvider": true,
				},
				"serverInfo": map[string]string{"name": "fake", "version": "1"},
			})
		case "initialized", "textDocument/didOpen", "textDocument/didClose", "exit":
		case "shutdown":
			s.respond(envelope.ID, nil)
		case "textDocument/documentSymbol":
			s.respond(envelope.ID, s.documents)
		case "textDocument/hover":
			s.respond(envelope.ID, map[string]any{"contents": MarkupContent{Kind: "markdown", Value: s.hover}})
		case "textDocument/references":
			s.respond(envelope.ID, s.references)
		case "workspace/symbol":
			s.respond(envelope.ID, s.workspaceSyms)
		default:
			s.respondError(envelope.ID, -32601, "method not found")
		}
	}
}

func (s *fakeServer) respond(id json.RawMessage, result any) {
	message := map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
	_ = writeTestEnvelope(s.conn, message)
}

func (s *fakeServer) respondError(id json.RawMessage, code int, message string) {
	_ = writeTestEnvelope(s.conn, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": message},
	})
}

func TestClientInitializeAndRequests(t *testing.T) {
	client, server := startFakeServer(t)
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.Initialize(ctx, root, nil); err != nil {
		t.Fatal(err)
	}
	if !client.Capabilities().HasDocumentSymbols() || !client.Capabilities().HasReferences() {
		t.Fatalf("capabilities not negotiated: %#v", client.Capabilities())
	}
	document := filepath.Join(root, "example.ts")
	if err := os.WriteFile(document, []byte("class Foo { bar() {} }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.DidOpen(ctx, document, "typescript", "class Foo { bar() {} }\n"); err != nil {
		t.Fatal(err)
	}
	symbols, err := client.DocumentSymbols(ctx, document)
	if err != nil {
		t.Fatal(err)
	}
	if len(symbols) != 1 || symbols[0].Name != "Foo" || len(symbols[0].Children) != 1 {
		t.Fatalf("unexpected symbols: %#v", symbols)
	}
	hover, _, err := client.Hover(ctx, document, Position{Line: 1, Character: 6})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hover, "Foo.bar") {
		t.Fatalf("unexpected hover: %q", hover)
	}
	server.references[0].URI, _ = PathToURI(document)
	locations, err := client.References(ctx, document, Position{Line: 1, Character: 6}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(locations) != 1 {
		t.Fatalf("unexpected references: %#v", locations)
	}
	if err := client.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestProviderExtractSymbols(t *testing.T) {
	client, _ := startFakeServer(t)
	root := t.TempDir()
	file := filepath.Join(root, "example.ts")
	if err := os.WriteFile(file, []byte("class Foo { bar() {} }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := &Provider{
		Profile: mustProfile(t, "typescript"),
		Starter: func(ctx context.Context, _ Profile, root string, _ Options) (SessionHandle, error) {
			if _, err := client.Initialize(ctx, root, nil); err != nil {
				return nil, err
			}
			return &fakeSession{client: client}, nil
		},
	}
	snapshot, err := provider.ExtractSymbols(context.Background(), &model.Source{
		Component: model.Component{Ecosystem: model.EcosystemNPM, Module: "example"},
		Dir:       root,
	}, support.SnapshotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Packages) == 0 || len(snapshot.Packages[0].Symbols) != 2 {
		t.Fatalf("unexpected snapshot: %#v", snapshot)
	}
	var method *model.Symbol
	for index := range snapshot.Packages[0].Symbols {
		symbol := &snapshot.Packages[0].Symbols[index]
		if symbol.Ref.Key() == "example:Foo.bar" {
			method = symbol
		}
	}
	if method == nil || method.Ref.Kind != model.SymbolMethod || !strings.Contains(method.Signature, "Foo.bar") {
		t.Fatalf("method not extracted: %#v", snapshot.Packages[0].Symbols)
	}
}

func TestProviderAnalyzeUsageWithDeclaration(t *testing.T) {
	client, server := startFakeServer(t)
	repo := t.TempDir()
	usageFile := filepath.Join(repo, "main.ts")
	if err := os.WriteFile(usageFile, []byte("foo.bar();\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	declarationFile := filepath.Join(t.TempDir(), "lib.ts")
	if err := os.WriteFile(declarationFile, []byte("class Foo { bar() {} }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	uri, _ := PathToURI(usageFile)
	server.references = []Location{{URI: uri, Range: Range{Start: Position{Line: 0, Character: 4}, End: Position{Line: 0, Character: 7}}}}

	provider := &Provider{
		Profile: mustProfile(t, "typescript"),
		Starter: func(ctx context.Context, _ Profile, root string, _ Options) (SessionHandle, error) {
			if _, err := client.Initialize(ctx, root, nil); err != nil {
				return nil, err
			}
			return &fakeSession{client: client}, nil
		},
	}
	symbol := model.SymbolRef{Package: "example", Receiver: "Foo", Name: "bar", Kind: model.SymbolMethod}
	index, err := provider.AnalyzeUsage(context.Background(), &model.Repository{Dir: repo, ModulePath: "example"}, support.UsageOptions{
		Declarations: []support.Declaration{{Symbol: symbol, File: declarationFile, Line: 1, Column: 7}},
	})
	if err != nil {
		t.Fatal(err)
	}
	usages := index.Symbols[symbol.Key()]
	if len(usages) != 1 || usages[0].File != "main.ts" || usages[0].Line != 1 {
		t.Fatalf("unexpected usages: %#v", usages)
	}
}

func TestProfileDetectionAndURIs(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"go.mod", "package.json", "tsconfig.json", "pyproject.toml", "pom.xml"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	profiles := DetectProfiles(root)
	names := make(map[string]bool)
	for _, profile := range profiles {
		names[profile.Name] = true
	}
	for _, expected := range []string{"go", "java", "python", "typescript"} {
		if !names[expected] {
			t.Errorf("profile %s not detected: %#v", expected, names)
		}
	}
	uri, err := PathToURI(root)
	if err != nil {
		t.Fatal(err)
	}
	path, err := URIToPath(uri)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(path) != filepath.Clean(root) {
		t.Fatalf("URI round trip: %q != %q", path, root)
	}
}

func TestNewLanguageProfiles(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"Cargo.toml":    "[package]\nname = \"demo-crate\"\n",
		"composer.json": `{"name":"vendor/package"}`,
		"Demo.csproj":   `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><AssemblyName>Demo</AssemblyName></PropertyGroup></Project>`,
		"demo.gemspec":  `Gem::Specification.new { |spec| spec.name = "demo-gem" }`,
		"Gemfile.lock":  "GEM\n  specs:\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	profiles := DetectProfiles(root)
	names := make(map[string]bool)
	for _, profile := range profiles {
		names[profile.Name] = true
	}
	for _, expected := range []string{"rust", "csharp", "php", "ruby"} {
		if !names[expected] {
			t.Errorf("profile %s not detected: %#v", expected, names)
		}
	}
	for alias, expected := range map[string]string{
		"cargo":    "rust",
		"dotnet":   "csharp",
		"nuget":    "csharp",
		"composer": "php",
		"gem":      "ruby",
	} {
		profile, ok := ProfileByName(alias)
		if !ok || profile.Name != expected {
			t.Errorf("alias %s -> %q, %t; want %s", alias, profile.Name, ok, expected)
		}
	}
	if got := ModuleName(root, mustProfile(t, "ruby")); got != "demo-gem" {
		t.Errorf("ruby module name = %q", got)
	}
	if got := ModuleName(root, mustProfile(t, "php")); got != "vendor/package" {
		t.Errorf("php module name = %q", got)
	}
}

func mustProfile(t *testing.T, name string) Profile {
	t.Helper()
	profile, ok := ProfileByName(name)
	if !ok {
		t.Fatalf("profile %s not found", name)
	}
	return profile
}

func readTestEnvelope(reader *bufio.Reader) (rpcEnvelope, error) {
	length := -1
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return rpcEnvelope{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(key), "content-length") {
			parsed, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return rpcEnvelope{}, err
			}
			length = parsed
		}
	}
	if length < 0 {
		return rpcEnvelope{}, fmt.Errorf("missing content-length")
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(reader, data); err != nil {
		return rpcEnvelope{}, err
	}
	var envelope rpcEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return rpcEnvelope{}, err
	}
	return envelope, nil
}

func writeTestEnvelope(writer io.Writer, message any) error {
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "Content-Length: %d\r\n\r\n", len(data)); err != nil {
		return err
	}
	_, err = writer.Write(data)
	return err
}
