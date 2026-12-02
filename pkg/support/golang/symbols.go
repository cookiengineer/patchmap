package golang

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/build"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/module"

	"github.com/cookiengineer/patchmap/internal/snapshot"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

const extractorVersion = "go-ast-v6"

// ExtractSymbols implements support.SymbolExtractor for Go source trees.
func (s *Support) ExtractSymbols(ctx context.Context, source *model.Source, opts support.SnapshotOptions) (*model.Snapshot, error) {
	if source == nil || source.Dir == "" {
		return nil, fmt.Errorf("go symbols: source directory is required")
	}
	if opts.GOOS == "" {
		opts.GOOS = s.goos
	}
	if opts.GOARCH == "" {
		opts.GOARCH = s.goarch
	}
	if opts.ModulePath == "" {
		opts.ModulePath = source.Component.Module
	}

	if cached, ok := s.loadSnapshot(source, opts); ok {
		return cached, nil
	}

	extractor := &astExtractor{
		sourceDir:  source.Dir,
		modulePath: opts.ModulePath,
		build: build.Context{
			GOOS:       opts.GOOS,
			GOARCH:     opts.GOARCH,
			CgoEnabled: false,
			BuildTags:  opts.BuildTags,
			Compiler:   "gc",
		},
		fset:         token.NewFileSet(),
		includeTests: opts.IncludeTests,
	}

	packages, err := extractor.extractAll(ctx)
	if err != nil {
		return nil, err
	}
	result := &model.Snapshot{
		SchemaVersion: 1,
		Component:     source.Component,
		ModulePath:    opts.ModulePath,
		GOOS:          opts.GOOS,
		GOARCH:        opts.GOARCH,
		Extractor:     extractorVersion,
		Packages:      packages,
	}
	snapshot.Canonicalize(result)
	hash, err := snapshot.ComputeHash(result)
	if err != nil {
		return nil, err
	}
	result.Hash = hash

	s.storeSnapshot(result, source, opts)
	return result, nil
}

func (s *Support) loadSnapshot(source *model.Source, opts support.SnapshotOptions) (*model.Snapshot, bool) {
	if s.cache == nil || source.Component.Version == "" {
		return nil, false
	}
	parts, err := snapshotCacheParts(source, opts)
	if err != nil {
		return nil, false
	}
	data, err := s.cache.ReadFile(parts...)
	if err != nil {
		return nil, false
	}
	decoded, err := snapshot.Decode(data)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func (s *Support) storeSnapshot(result *model.Snapshot, source *model.Source, opts support.SnapshotOptions) {
	if s.cache == nil || source.Component.Version == "" {
		return
	}
	parts, err := snapshotCacheParts(source, opts)
	if err != nil {
		return
	}
	data, err := snapshot.Encode(result)
	if err != nil {
		return
	}
	_ = s.cache.WriteFileIfMissing(data, parts...)
}

func snapshotCacheParts(source *model.Source, opts support.SnapshotOptions) ([]string, error) {
	escapedModule, err := module.EscapePath(source.Component.Module)
	if err != nil {
		return nil, err
	}
	escapedVersion, err := module.EscapeVersion(source.Component.Version)
	if err != nil {
		return nil, err
	}
	key := fmt.Sprintf("%s-%s-%s", opts.GOOS, opts.GOARCH, extractorVersion)
	if opts.IncludeTests {
		key += "-tests"
	}
	if len(opts.BuildTags) > 0 {
		tags := append([]string(nil), opts.BuildTags...)
		sort.Strings(tags)
		key += "-" + strings.Join(tags, ",")
	}
	return []string{"snapshots", escapedModule + "@" + escapedVersion, key + ".json.gz"}, nil
}

type astExtractor struct {
	sourceDir    string
	modulePath   string
	build        build.Context
	fset         *token.FileSet
	includeTests bool
}

func (e *astExtractor) extractAll(ctx context.Context) ([]model.PackageSnapshot, error) {
	if e.modulePath == "" {
		e.modulePath = modulePathFromSource(e.sourceDir)
	}
	packages := make([]model.PackageSnapshot, 0)
	directories := make([]string, 0)
	err := filepath.WalkDir(e.sourceDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		if path != e.sourceDir {
			name := entry.Name()
			if name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
		}
		directories = append(directories, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(directories)

	for _, dir := range directories {
		pkg, ok, err := e.extractPackage(ctx, dir)
		if err != nil {
			return nil, err
		}
		if ok {
			packages = append(packages, pkg)
		}
	}
	return packages, nil
}

func (e *astExtractor) extractPackage(ctx context.Context, dir string) (model.PackageSnapshot, bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return model.PackageSnapshot{}, false, err
	}

	type parsedFile struct {
		name    string
		rel     string
		file    *ast.File
		imports map[string]string
	}
	files := make([]parsedFile, 0)
	packageName := ""

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		name := entry.Name()
		if !e.includeTests && strings.HasSuffix(name, "_test.go") {
			continue
		}
		match, err := e.build.MatchFile(dir, name)
		if err != nil || !match {
			continue
		}
		path := filepath.Join(dir, name)
		parsed, err := parser.ParseFile(e.fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return model.PackageSnapshot{}, false, err
		}
		if strings.HasSuffix(parsed.Name.Name, "_test") {
			continue
		}
		if packageName == "" {
			packageName = parsed.Name.Name
		}
		if parsed.Name.Name != packageName {
			continue
		}
		rel, err := filepath.Rel(e.sourceDir, path)
		if err != nil {
			rel = path
		}
		files = append(files, parsedFile{
			name:    path,
			rel:     filepath.ToSlash(rel),
			file:    parsed,
			imports: importAliases(parsed),
		})
	}
	if len(files) == 0 {
		return model.PackageSnapshot{}, false, nil
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })

	importPath := e.packageImportPath(dir)
	pkg := model.PackageSnapshot{ImportPath: importPath, Name: packageName}
	for _, file := range files {
		pkg.Files = append(pkg.Files, file.rel)

		for _, decl := range file.file.Decls {
			if err := ctx.Err(); err != nil {
				return model.PackageSnapshot{}, false, err
			}
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(decl.Name.Name) {
					continue
				}
				symbol := e.funcSymbol(decl, file.imports, file.rel)
				if symbol.Ref.Receiver != "" && !ast.IsExported(symbol.Ref.Receiver) {
					continue
				}
				pkg.Symbols = append(pkg.Symbols, symbol)
			case *ast.GenDecl:
				symbols := e.genDeclSymbols(decl, file.imports, file.rel)
				pkg.Symbols = append(pkg.Symbols, symbols...)
			}
		}
	}
	return pkg, true, nil
}

func (e *astExtractor) packageImportPath(dir string) string {
	rel, err := filepath.Rel(e.sourceDir, dir)
	if err != nil || rel == "." {
		return e.modulePath
	}
	rel = filepath.ToSlash(rel)
	if e.modulePath == "" {
		return rel
	}
	return strings.TrimRight(e.modulePath, "/") + "/" + rel
}

func (e *astExtractor) funcSymbol(decl *ast.FuncDecl, imports map[string]string, file string) model.Symbol {
	ref := model.SymbolRef{
		Package: e.packageImportPath(filepath.Dir(filepath.Join(e.sourceDir, file))),
		Name:    decl.Name.Name,
		Kind:    model.SymbolFunc,
	}
	if decl.Recv != nil && len(decl.Recv.List) > 0 {
		ref.Receiver = receiverName(decl.Recv.List[0].Type)
		ref.Kind = model.SymbolMethod
	}
	doc := commentText(decl.Doc)
	return model.Symbol{
		Ref:           ref,
		Signature:     e.funcSignature(decl.Type, imports),
		TypeSignature: e.funcTypeSignature(decl.Type, imports),
		Doc:           doc,
		Deprecated:    strings.Contains(doc, "Deprecated:"),
		BodyHash:      bodyHash(e.fset, decl.Body),
		Position:      e.position(decl.Pos()),
	}
}

func (e *astExtractor) genDeclSymbols(decl *ast.GenDecl, imports map[string]string, file string) []model.Symbol {
	if decl.Tok != token.TYPE && decl.Tok != token.CONST && decl.Tok != token.VAR {
		return nil
	}
	doc := commentText(decl.Doc)
	symbols := make([]model.Symbol, 0)
	for _, spec := range decl.Specs {
		switch spec := spec.(type) {
		case *ast.TypeSpec:
			if !ast.IsExported(spec.Name.Name) {
				continue
			}
			ref := model.SymbolRef{
				Package:  e.packageImportPath(filepath.Dir(filepath.Join(e.sourceDir, file))),
				Receiver: "",
				Name:     spec.Name.Name,
				Kind:     model.SymbolType,
			}
			underlying := e.typeString(spec.Type, imports)
			typeParams := e.typeParamsString(spec.TypeParams, imports)
			symbol := model.Symbol{
				Ref:                 ref,
				Signature:           "type " + spec.Name.Name + typeParams + " " + underlying,
				TypeParams:          typeParams,
				TypeParamsSignature: e.typeParamsTypeSignature(spec.TypeParams, imports),
				Underlying:          underlying,
				Alias:               spec.Assign != token.NoPos,
				Doc:                 doc,
				Deprecated:          strings.Contains(doc, "Deprecated:"),
				Position:            e.position(spec.Pos()),
			}
			symbol.Fields = e.structFields(spec.Type, imports)
			symbols = append(symbols, symbol)
			symbols = append(symbols, e.interfaceSymbols(ref, spec.Type, imports, doc)...)
		case *ast.ValueSpec:
			for _, name := range spec.Names {
				if !ast.IsExported(name.Name) {
					continue
				}
				kind := model.SymbolVar
				prefix := "var"
				if decl.Tok == token.CONST {
					kind = model.SymbolConst
					prefix = "const"
				}
				typeName := ""
				if spec.Type != nil {
					typeName = e.typeString(spec.Type, imports)
				}
				value := valueString(e.fset, spec.Values)
				signature := prefix + " " + name.Name
				if typeName != "" {
					signature += " " + typeName
				}
				if value != "" {
					signature += " = " + value
				}
				symbols = append(symbols, model.Symbol{
					Ref: model.SymbolRef{
						Package: e.packageImportPath(filepath.Dir(filepath.Join(e.sourceDir, file))),
						Name:    name.Name,
						Kind:    kind,
					},
					Signature:  signature,
					Underlying: typeName,
					Doc:        doc,
					Deprecated: strings.Contains(doc, "Deprecated:"),
					Position:   e.position(name.Pos()),
				})
			}
		}
	}
	return symbols
}

func (e *astExtractor) interfaceSymbols(parent model.SymbolRef, expr ast.Expr, imports map[string]string, doc string) []model.Symbol {
	iface, ok := expr.(*ast.InterfaceType)
	if !ok || iface.Methods == nil {
		return nil
	}
	symbols := make([]model.Symbol, 0)
	for _, field := range iface.Methods.List {
		funcType, ok := field.Type.(*ast.FuncType)
		if !ok {
			continue
		}
		for _, name := range field.Names {
			symbols = append(symbols, model.Symbol{
				Ref: model.SymbolRef{
					Package:  parent.Package,
					Receiver: parent.Name,
					Name:     name.Name,
					Kind:     model.SymbolInterfaceMethod,
				},
				Signature:     e.funcSignature(funcType, imports),
				TypeSignature: e.funcTypeSignature(funcType, imports),
				Doc:           doc,
				Deprecated:    strings.Contains(doc, "Deprecated:"),
				Position:      e.position(name.Pos()),
			})
		}
	}
	return symbols
}

func (e *astExtractor) structFields(expr ast.Expr, imports map[string]string) []model.Field {
	structType, ok := expr.(*ast.StructType)
	if !ok || structType.Fields == nil {
		return nil
	}
	fields := make([]model.Field, 0)
	for _, field := range structType.Fields.List {
		fieldType := e.typeString(field.Type, imports)
		tag := ""
		if field.Tag != nil {
			tag, _ = strconv.Unquote(field.Tag.Value)
		}
		if len(field.Names) == 0 {
			name := embeddedName(field.Type)
			fields = append(fields, model.Field{
				Name:     name,
				Type:     fieldType,
				Tag:      tag,
				Embedded: true,
				Exported: ast.IsExported(name),
			})
			continue
		}
		for _, name := range field.Names {
			fields = append(fields, model.Field{
				Name:     name.Name,
				Type:     fieldType,
				Tag:      tag,
				Exported: ast.IsExported(name.Name),
			})
		}
	}
	// Only exported fields participate in the public API. Keep embedded
	// exported fields so promoted selectors can be diffed.
	exported := fields[:0]
	for _, field := range fields {
		if field.Exported {
			exported = append(exported, field)
		}
	}
	return exported
}

func (e *astExtractor) position(pos token.Pos) model.Location {
	position := e.fset.Position(pos)
	file := position.Filename
	if rel, err := filepath.Rel(e.sourceDir, file); err == nil {
		file = filepath.ToSlash(rel)
	}
	return model.Location{File: file, Line: position.Line, Column: position.Column}
}

func (e *astExtractor) typeString(expr ast.Expr, imports map[string]string) string {
	if expr == nil {
		return ""
	}
	switch expr := expr.(type) {
	case *ast.Ident:
		return expr.Name
	case *ast.SelectorExpr:
		if ident, ok := expr.X.(*ast.Ident); ok {
			if path, ok := imports[ident.Name]; ok {
				return path + "." + expr.Sel.Name
			}
		}
		return e.typeString(expr.X, imports) + "." + expr.Sel.Name
	case *ast.StarExpr:
		return "*" + e.typeString(expr.X, imports)
	case *ast.ArrayType:
		length := ""
		if expr.Len != nil {
			length = e.typeString(expr.Len, imports)
		}
		return "[" + length + "]" + e.typeString(expr.Elt, imports)
	case *ast.MapType:
		return "map[" + e.typeString(expr.Key, imports) + "]" + e.typeString(expr.Value, imports)
	case *ast.ChanType:
		prefix := "chan "
		if expr.Dir == ast.RECV {
			prefix = "<-chan "
		} else if expr.Dir == ast.SEND {
			prefix = "chan<- "
		}
		return prefix + e.typeString(expr.Value, imports)
	case *ast.FuncType:
		return e.funcSignature(expr, imports)
	case *ast.InterfaceType:
		return e.interfaceString(expr, imports)
	case *ast.StructType:
		return e.structString(expr, imports)
	case *ast.Ellipsis:
		return "..." + e.typeString(expr.Elt, imports)
	case *ast.IndexExpr:
		return e.typeString(expr.X, imports) + "[" + e.typeString(expr.Index, imports) + "]"
	case *ast.IndexListExpr:
		parts := make([]string, 0, len(expr.Indices))
		for _, index := range expr.Indices {
			parts = append(parts, e.typeString(index, imports))
		}
		return e.typeString(expr.X, imports) + "[" + strings.Join(parts, ", ") + "]"
	case *ast.ParenExpr:
		return "(" + e.typeString(expr.X, imports) + ")"
	case *ast.UnaryExpr:
		return expr.Op.String() + e.typeString(expr.X, imports)
	case *ast.BasicLit:
		return expr.Value
	default:
		return formatExpr(e.fset, expr)
	}
}

func (e *astExtractor) structString(expr *ast.StructType, imports map[string]string) string {
	fields := make([]string, 0)
	if expr.Fields != nil {
		for _, field := range expr.Fields.List {
			fieldType := e.typeString(field.Type, imports)
			tag := ""
			if field.Tag != nil {
				tag = " " + field.Tag.Value
			}
			if len(field.Names) == 0 {
				name := embeddedName(field.Type)
				if !ast.IsExported(name) {
					continue
				}
				fields = append(fields, fieldType+tag)
				continue
			}
			names := make([]string, 0, len(field.Names))
			for _, name := range field.Names {
				if !ast.IsExported(name.Name) {
					continue
				}
				names = append(names, name.Name)
			}
			if len(names) == 0 {
				continue
			}
			fields = append(fields, strings.Join(names, ", ")+" "+fieldType+tag)
		}
	}
	return "struct{" + strings.Join(fields, "; ") + "}"
}

func (e *astExtractor) interfaceString(expr *ast.InterfaceType, imports map[string]string) string {
	entries := make([]string, 0)
	if expr.Methods != nil {
		for _, field := range expr.Methods.List {
			if len(field.Names) == 0 {
				entries = append(entries, e.typeString(field.Type, imports))
				continue
			}
			names := make([]string, 0, len(field.Names))
			for _, name := range field.Names {
				names = append(names, name.Name)
			}
			entries = append(entries, strings.Join(names, ", ")+" "+e.typeString(field.Type, imports))
		}
	}
	sort.Strings(entries)
	return "interface{" + strings.Join(entries, "; ") + "}"
}

func (e *astExtractor) funcSignature(expr *ast.FuncType, imports map[string]string) string {
	if expr == nil {
		return ""
	}
	typeParams := e.typeParamsString(expr.TypeParams, imports)
	params := e.fieldListString(expr.Params, imports)
	results := ""
	if expr.Results != nil && len(expr.Results.List) > 0 {
		result := e.fieldListString(expr.Results, imports)
		if len(expr.Results.List) == 1 && len(expr.Results.List[0].Names) == 0 {
			results = " " + result
		} else {
			results = " (" + result + ")"
		}
	}
	return "func" + typeParams + "(" + params + ")" + results
}

func (e *astExtractor) funcTypeSignature(expr *ast.FuncType, imports map[string]string) string {
	if expr == nil {
		return ""
	}
	typeParams := e.typeParamsTypeSignature(expr.TypeParams, imports)
	params := e.fieldTypesString(expr.Params, imports)
	results := ""
	if expr.Results != nil && len(expr.Results.List) > 0 {
		result := e.fieldTypesString(expr.Results, imports)
		if len(expr.Results.List) == 1 && len(expr.Results.List[0].Names) == 0 {
			results = " " + result
		} else {
			results = " (" + result + ")"
		}
	}
	return "func" + typeParams + "(" + params + ")" + results
}

func (e *astExtractor) typeParamsTypeSignature(params *ast.FieldList, imports map[string]string) string {
	if params == nil || len(params.List) == 0 {
		return ""
	}
	parts := make([]string, 0)
	for _, field := range params.List {
		typeName := e.typeString(field.Type, imports)
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for index := 0; index < count; index++ {
			parts = append(parts, typeName)
		}
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func (e *astExtractor) fieldTypesString(fields *ast.FieldList, imports map[string]string) string {
	if fields == nil {
		return ""
	}
	parts := make([]string, 0)
	for _, field := range fields.List {
		typeName := e.typeString(field.Type, imports)
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for index := 0; index < count; index++ {
			parts = append(parts, typeName)
		}
	}
	return strings.Join(parts, ", ")
}

func (e *astExtractor) typeParamsString(params *ast.FieldList, imports map[string]string) string {
	if params == nil || len(params.List) == 0 {
		return ""
	}
	return "[" + e.fieldListString(params, imports) + "]"
}

func (e *astExtractor) fieldListString(fields *ast.FieldList, imports map[string]string) string {
	if fields == nil {
		return ""
	}
	parts := make([]string, 0, len(fields.List))
	for _, field := range fields.List {
		typeName := e.typeString(field.Type, imports)
		if len(field.Names) == 0 {
			parts = append(parts, typeName)
			continue
		}
		names := make([]string, 0, len(field.Names))
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
		parts = append(parts, strings.Join(names, ", ")+" "+typeName)
	}
	return strings.Join(parts, ", ")
}

func receiverName(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.Ident:
		return expr.Name
	case *ast.SelectorExpr:
		return expr.Sel.Name
	case *ast.StarExpr:
		return receiverName(expr.X)
	case *ast.IndexExpr:
		return receiverName(expr.X)
	case *ast.IndexListExpr:
		return receiverName(expr.X)
	case *ast.ParenExpr:
		return receiverName(expr.X)
	default:
		return ""
	}
}

func embeddedName(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.Ident:
		return expr.Name
	case *ast.SelectorExpr:
		return expr.Sel.Name
	case *ast.StarExpr:
		return embeddedName(expr.X)
	case *ast.IndexExpr:
		return embeddedName(expr.X)
	case *ast.IndexListExpr:
		return embeddedName(expr.X)
	default:
		return ""
	}
}

func importAliases(file *ast.File) map[string]string {
	result := make(map[string]string)
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := ""
		if spec.Name != nil {
			name = spec.Name.Name
		} else {
			name = guessPackageName(path)
		}
		if name == "" || name == "_" || name == "." {
			continue
		}
		result[name] = path
	}
	return result
}

func guessPackageName(path string) string {
	parts := strings.Split(strings.TrimRight(path, "/"), "/")
	if len(parts) == 0 {
		return path
	}
	name := parts[len(parts)-1]
	if index := strings.IndexByte(name, '.'); index > 0 {
		name = name[:index]
	}
	return name
}

func commentText(group *ast.CommentGroup) string {
	if group == nil {
		return ""
	}
	return strings.TrimSpace(group.Text())
}

func bodyHash(fset *token.FileSet, body *ast.BlockStmt) string {
	if body == nil {
		return ""
	}
	var buffer bytes.Buffer
	if err := format.Node(&buffer, fset, body); err != nil {
		return ""
	}
	sum := sha256.Sum256(buffer.Bytes())
	return hex.EncodeToString(sum[:])
}

func valueString(fset *token.FileSet, values []ast.Expr) string {
	if len(values) == 0 {
		return ""
	}
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, formatExpr(fset, value))
	}
	return strings.Join(parts, ", ")
}

func formatExpr(fset *token.FileSet, expr ast.Expr) string {
	var buffer bytes.Buffer
	if err := format.Node(&buffer, fset, expr); err != nil {
		return ""
	}
	return buffer.String()
}

func modulePathFromSource(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "module "))
		}
	}
	return ""
}
