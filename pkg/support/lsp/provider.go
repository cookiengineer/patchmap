package lsp

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/cookiengineer/patchmap/internal/snapshot"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

// SessionHandle is the subset of Session needed by the provider and by tests.
type SessionHandle interface {
	LSP() *Client
	Close(context.Context) error
}

// SessionStarter starts a language server. Tests can inject an in-memory client.
type SessionStarter func(ctx context.Context, profile Profile, root string, opts Options) (SessionHandle, error)

// Provider implements SymbolExtractor and UsageAnalyzer using a language server.
type Provider struct {
	Profile Profile
	Options Options
	Starter SessionStarter
}

// NewProvider creates a provider for a built-in profile.
func NewProvider(name string, opts Options) (*Provider, error) {
	profile, ok := ProfileByName(name)
	if !ok {
		return nil, fmt.Errorf("unknown LSP profile %q", name)
	}
	return &Provider{Profile: profile, Options: opts}, nil
}

// ExtractSymbols implements support.SymbolExtractor.
func (p *Provider) ExtractSymbols(ctx context.Context, source *model.Source, opts support.SnapshotOptions) (*model.Snapshot, error) {
	if source == nil || source.Dir == "" {
		return nil, fmt.Errorf("lsp symbols: source directory is required")
	}
	session, err := p.start(ctx, source.Dir)
	if err != nil {
		return nil, err
	}
	defer session.Close(context.Background())
	client := session.LSP()
	if client == nil {
		return nil, fmt.Errorf("lsp symbols: nil client")
	}
	if !client.Capabilities().HasDocumentSymbols() {
		return nil, fmt.Errorf("lsp profile %s does not support documentSymbol", p.Profile.Name)
	}

	packages := make(map[string]*model.PackageSnapshot)
	err = filepath.WalkDir(source.Dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if path != source.Dir && skipSourceDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !p.Profile.SupportsFile(path) {
			return nil
		}
		if !opts.IncludeTests && isTestFile(path) {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if err := client.DidOpen(ctx, path, p.Profile.LanguageID, string(content)); err != nil {
			return nil
		}
		defer client.DidClose(context.Background(), path)

		symbols, err := client.DocumentSymbols(ctx, path)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(source.Dir, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		pkgPath := p.Profile.PackagePath(source.Component.Module, rel)
		pkg := packages[pkgPath]
		if pkg == nil {
			pkg = &model.PackageSnapshot{ImportPath: pkgPath, Name: packageName(rel)}
			packages[pkgPath] = pkg
		}
		pkg.Files = append(pkg.Files, rel)
		p.flattenSymbols(ctx, client, pkg, symbols, rel, path, "", 0)
		return nil
	})
	if err != nil {
		return nil, err
	}

	snapshotValue := &model.Snapshot{
		SchemaVersion: 1,
		Component:     source.Component,
		ModulePath:    source.Component.Module,
		GOOS:          opts.GOOS,
		GOARCH:        opts.GOARCH,
		Extractor:     "lsp-" + p.Profile.Name,
	}
	for _, pkg := range packages {
		snapshotValue.Packages = append(snapshotValue.Packages, *pkg)
	}
	snapshot.Canonicalize(snapshotValue)
	hash, err := snapshot.ComputeHash(snapshotValue)
	if err != nil {
		return nil, err
	}
	snapshotValue.Hash = hash
	return snapshotValue, nil
}

func (p *Provider) flattenSymbols(ctx context.Context, client *Client, pkg *model.PackageSnapshot, symbols []DocumentSymbol, fileRel, fileAbs, receiver string, parentKind int) {
	for _, documentSymbol := range symbols {
		if documentSymbol.Name == "" {
			continue
		}
		if documentSymbol.Kind == SymbolKindFile {
			continue
		}
		if documentSymbol.Kind == SymbolKindModule || documentSymbol.Kind == SymbolKindNamespace || documentSymbol.Kind == SymbolKindPackage {
			// Keep the namespace/module hierarchy in symbol keys and recurse
			// into its children instead of dropping them.
			childReceiver := receiver
			if documentSymbol.Name != "" {
				if childReceiver == "" {
					childReceiver = documentSymbol.Name
				} else {
					childReceiver += "." + documentSymbol.Name
				}
			}
			if len(documentSymbol.Children) > 0 {
				p.flattenSymbols(ctx, client, pkg, documentSymbol.Children, fileRel, fileAbs, childReceiver, documentSymbol.Kind)
			}
			continue
		}
		kind := mapSymbolKind(documentSymbol.Kind, parentKind)
		if kind == model.SymbolUnknown {
			kind = model.SymbolType
		}
		hoverText := ""
		position := documentSymbol.SelectionRange.Start
		if position.Line == 0 && position.Character == 0 && documentSymbol.Range.Start.Line != 0 {
			position = documentSymbol.Range.Start
		}
		if client.Capabilities().HasHover() {
			hoverText, _, _ = client.Hover(ctx, fileAbs, position)
			hoverText = normalizeHover(hoverText)
		}
		if p.skipSymbol(documentSymbol.Name, hoverText) {
			continue
		}
		symbol := model.Symbol{
			Ref: model.SymbolRef{
				Package:  pkg.ImportPath,
				Receiver: receiver,
				Name:     documentSymbol.Name,
				Kind:     kind,
			},
			Signature:  hoverText,
			Doc:        documentSymbol.Detail,
			Deprecated: documentSymbol.Deprecated || hasDeprecatedTag(documentSymbol.Tags),
			Position: model.Location{
				File:   fileRel,
				Line:   position.Line + 1,
				Column: position.Character + 1,
			},
		}
		pkg.Symbols = append(pkg.Symbols, symbol)

		childReceiver := receiver
		if isContainerKind(kind) {
			if receiver == "" {
				childReceiver = documentSymbol.Name
			} else {
				childReceiver = receiver + "." + documentSymbol.Name
			}
		}
		if len(documentSymbol.Children) > 0 && isContainerKind(kind) {
			p.flattenSymbols(ctx, client, pkg, documentSymbol.Children, fileRel, fileAbs, childReceiver, documentSymbol.Kind)
		}
	}
}

// AnalyzeUsage implements support.UsageAnalyzer for LSP-backed languages.
func (p *Provider) AnalyzeUsage(ctx context.Context, repo *model.Repository, opts support.UsageOptions) (*model.UsageIndex, error) {
	if repo == nil || repo.Dir == "" {
		return nil, fmt.Errorf("lsp usage: repository directory is required")
	}
	root, err := filepath.Abs(repo.Dir)
	if err != nil {
		root = repo.Dir
	}
	session, err := p.start(ctx, root)
	if err != nil {
		return nil, err
	}
	defer session.Close(context.Background())
	client := session.LSP()
	if client == nil {
		return nil, fmt.Errorf("lsp usage: nil client")
	}
	if !client.Capabilities().HasReferences() {
		return nil, fmt.Errorf("lsp profile %s does not support references", p.Profile.Name)
	}
	openWorkspaceFiles(ctx, client, root, p.Profile, opts.IncludeTests)

	index := &model.UsageIndex{
		ModulePath:      repo.ModulePath,
		Packages:        make(map[string][]string),
		Symbols:         make(map[string][]model.UsageRef),
		UnkeyedLiterals: make(map[string][]model.UsageRef),
		Implementations: make(map[string][]model.UsageRef),
	}
	seen := make(map[string]bool)
	addReferences := func(symbol model.SymbolRef, file string, position Position) error {
		locations, err := client.References(ctx, file, position, false)
		if err != nil {
			return err
		}
		for _, location := range locations {
			path, err := URIToPath(location.URI)
			if err != nil {
				continue
			}
			rel, ok := relativeTo(root, path)
			if !ok {
				continue
			}
			if !opts.IncludeTests && isTestFile(path) {
				continue
			}
			key := symbol.Key() + ":" + rel + ":" + fmt.Sprint(location.Range.Start.Line)
			if seen[key] {
				continue
			}
			seen[key] = true
			index.Symbols[symbol.Key()] = append(index.Symbols[symbol.Key()], model.UsageRef{
				Symbol: symbol,
				File:   rel,
				Line:   location.Range.Start.Line + 1,
				Column: location.Range.Start.Character + 1,
				InTest: isTestFile(path),
			})
		}
		return nil
	}

	for _, declaration := range opts.Declarations {
		path := declaration.File
		if path == "" {
			continue
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		_ = client.DidOpen(ctx, path, p.Profile.LanguageID, string(content))
		line := declaration.Line - 1
		if line < 0 {
			line = 0
		}
		column := declaration.Column - 1
		if column < 0 {
			column = 0
		}
		_ = addReferences(declaration.Symbol, path, Position{Line: line, Character: column})
	}

	if len(opts.Declarations) == 0 {
		if len(opts.Symbols) > 0 && !client.Capabilities().HasWorkspaceSymbols() {
			index.LoadErrors = append(index.LoadErrors, "workspace/symbol is not supported by the language server")
			return index, nil
		}
		for _, symbol := range opts.Symbols {
			symbols, err := client.WorkspaceSymbols(ctx, symbol.Name)
			if err != nil {
				index.LoadErrors = append(index.LoadErrors, err.Error())
				continue
			}
			for _, candidate := range symbols {
				if candidate.Name != symbol.Name {
					continue
				}
				path, err := URIToPath(candidate.Location.URI)
				if err != nil {
					continue
				}
				content, err := os.ReadFile(path)
				if err != nil {
					continue
				}
				_ = client.DidOpen(ctx, path, p.Profile.LanguageID, string(content))
				if err := addReferences(symbol, path, candidate.Location.Range.Start); err != nil {
					index.LoadErrors = append(index.LoadErrors, err.Error())
				}
			}
		}
		if len(opts.Symbols) > 0 {
			index.LoadErrors = append(index.LoadErrors, "usage mapped through workspace/symbol; confidence is reduced")
		}
	}

	for key := range index.Symbols {
		sort.Slice(index.Symbols[key], func(i, j int) bool {
			left, right := index.Symbols[key][i], index.Symbols[key][j]
			if left.File == right.File {
				return left.Line < right.Line
			}
			return left.File < right.File
		})
	}
	return index, nil
}

func openWorkspaceFiles(ctx context.Context, client *Client, root string, profile Profile, includeTests bool) {
	count := 0
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && skipSourceDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if count >= 2000 || !profile.SupportsFile(path) {
			return nil
		}
		if !includeTests && isTestFile(path) {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if err := client.DidOpen(ctx, path, profile.LanguageID, string(content)); err != nil {
			return nil
		}
		count++
		return nil
	})
}

func (p *Provider) start(ctx context.Context, root string) (SessionHandle, error) {
	if p.Starter != nil {
		return p.Starter(ctx, p.Profile, root, p.Options)
	}
	return StartSession(ctx, p.Profile, root, p.Options)
}

func (p *Provider) skipSymbol(name, hover string) bool {
	switch p.Profile.Name {
	case "go":
		runes := []rune(name)
		return len(runes) == 0 || !unicode.IsUpper(runes[0])
	case "python":
		return strings.HasPrefix(name, "_")
	case "java", "csharp", "php":
		return strings.Contains(hover, "private ") && !strings.Contains(hover, "protected ") && !strings.Contains(hover, "public ")
	case "ruby":
		return strings.HasPrefix(name, "_") || (strings.Contains(hover, "private ") && !strings.Contains(hover, "public "))
	default:
		return strings.HasPrefix(name, "__")
	}
}

func mapSymbolKind(kind, parentKind int) model.SymbolKind {
	switch kind {
	case SymbolKindMethod, SymbolKindConstructor:
		if parentKind == SymbolKindInterface {
			return model.SymbolInterfaceMethod
		}
		return model.SymbolMethod
	case SymbolKindFunction:
		return model.SymbolFunc
	case SymbolKindClass, SymbolKindInterface, SymbolKindStruct, SymbolKindEnum, SymbolKindObject:
		return model.SymbolType
	case SymbolKindField, SymbolKindProperty:
		return model.SymbolField
	case SymbolKindConstant:
		return model.SymbolConst
	case SymbolKindVariable:
		return model.SymbolVar
	case SymbolKindModule, SymbolKindNamespace, SymbolKindPackage:
		return model.SymbolType
	case SymbolKindTypeParameter:
		return model.SymbolType
	default:
		return model.SymbolUnknown
	}
}

func isContainerKind(kind model.SymbolKind) bool {
	return kind == model.SymbolType
}

func hasDeprecatedTag(tags []int) bool {
	for _, tag := range tags {
		if tag == 1 {
			return true
		}
	}
	return false
}

func normalizeHover(text string) string {
	text = strings.TrimSpace(text)
	if index := strings.Index(text, "```"); index >= 0 {
		rest := text[index+3:]
		if newline := strings.IndexByte(rest, '\n'); newline >= 0 {
			rest = rest[newline+1:]
		}
		if end := strings.Index(rest, "```"); end >= 0 {
			rest = rest[:end]
		}
		text = strings.TrimSpace(rest)
	}
	return strings.TrimSpace(text)
}

func skipSourceDirectory(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch strings.ToLower(name) {
	case "vendor", "node_modules", "build", "target", "testdata",
		"venv", "site-packages", "__pycache__", "tox", "gradle",
		"bin", "obj", "coverage", ".bundle", "tmp", "dist":
		return true
	default:
		return false
	}
}

func isTestFile(path string) bool {
	lower := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(lower)
	return strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, "_test.rs") ||
		strings.HasSuffix(base, "_spec.rb") ||
		strings.HasPrefix(base, "test_") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") ||
		strings.Contains(base, ".tests.cs") ||
		strings.Contains(base, ".test.cs") ||
		strings.HasSuffix(base, "test.php") ||
		strings.Contains(lower, "/test/") ||
		strings.Contains(lower, "/tests/") ||
		strings.Contains(lower, "/spec/")
}

func packageName(relativeFile string) string {
	dir := filepath.Dir(relativeFile)
	if dir == "." || dir == "" || dir == string(filepath.Separator) {
		return "pkg"
	}
	return filepath.Base(dir)
}

func relativeTo(root, path string) (string, bool) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

var (
	_ support.SymbolExtractor = (*Provider)(nil)
	_ support.UsageAnalyzer   = (*Provider)(nil)
)
