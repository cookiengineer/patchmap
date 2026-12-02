// Package usage indexes symbols referenced by the requiring repository.
package usage

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

// Analyze implements support.UsageAnalyzer for Go repositories.
type Analyzer struct{}

// New returns a Go usage analyzer.
func New() *Analyzer {
	return &Analyzer{}
}

// Analyze loads the repository and indexes external symbol references.
func (a *Analyzer) Analyze(ctx context.Context, repo *model.Repository, opts support.UsageOptions) (*model.UsageIndex, error) {
	if repo == nil || repo.Dir == "" {
		return nil, fmt.Errorf("usage analysis: repository directory is required")
	}
	patterns := opts.Patterns
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	cfg := &packages.Config{
		Context: ctx,
		Dir:     repo.Dir,
		Tests:   opts.IncludeTests,
		Mode: packages.NeedName |
			packages.NeedFiles |
			packages.NeedImports |
			packages.NeedTypes |
			packages.NeedTypesInfo |
			packages.NeedSyntax |
			packages.NeedDeps |
			packages.NeedModule,
	}
	loaded, err := packages.Load(cfg, patterns...)
	if err != nil {
		return nil, err
	}
	if len(loaded) == 0 {
		return nil, fmt.Errorf("usage analysis: no packages matched %s", strings.Join(patterns, " "))
	}

	modulePath := repo.ModulePath
	if modulePath == "" {
		for _, pkg := range loaded {
			if pkg.Module != nil && pkg.Module.Main {
				modulePath = pkg.Module.Path
				break
			}
		}
	}
	repoPackages := make(map[string]bool)
	for _, pkg := range loaded {
		repoPackages[pkg.PkgPath] = true
	}

	index := &model.UsageIndex{
		ModulePath:      modulePath,
		Packages:        make(map[string][]string),
		Symbols:         make(map[string][]model.UsageRef),
		UnkeyedLiterals: make(map[string][]model.UsageRef),
		Implementations: make(map[string][]model.UsageRef),
	}
	for _, pkg := range loaded {
		for _, loadError := range pkg.Errors {
			index.LoadErrors = append(index.LoadErrors, loadError.Error())
		}
		if pkg.TypesInfo == nil || pkg.Fset == nil {
			continue
		}
		if len(pkg.Imports) > 0 {
			imports := make([]string, 0, len(pkg.Imports))
			for path := range pkg.Imports {
				imports = append(imports, path)
			}
			sort.Strings(imports)
			index.Packages[pkg.PkgPath] = imports
		}
		collectImplementations(pkg, repoPackages, index, repo.Dir)
		for _, file := range pkg.Syntax {
			position := pkg.Fset.Position(file.Pos())
			filename := position.Filename
			if filename == "" {
				continue
			}
			rel, err := filepath.Rel(repo.Dir, filename)
			if err != nil {
				rel = filename
			}
			rel = filepath.ToSlash(rel)
			inTest := strings.HasSuffix(filename, "_test.go")
			if inTest && !opts.IncludeTests {
				continue
			}
			ranges := functionRanges(pkg.Fset, file)
			called := calledPositions(file)
			seen := make(map[string]bool)
			selectorSels := make(map[*ast.Ident]bool)
			keyedFields := make(map[*ast.Ident]bool)

			add := func(object types.Object, expr ast.Expr, receiver string, kind model.SymbolKind) {
				if object == nil || object.Pkg() == nil {
					return
				}
				pkgPath := object.Pkg().Path()
				if pkgPath == "" || repoPackages[pkgPath] {
					return
				}
				ref := model.SymbolRef{
					Package:  pkgPath,
					Receiver: receiver,
					Name:     object.Name(),
					Kind:     kind,
				}
				position := pkg.Fset.Position(expr.Pos())
				key := ref.Key() + ":" + rel + ":" + fmt.Sprint(position.Line)
				if seen[key] {
					return
				}
				seen[key] = true
				index.Symbols[ref.Key()] = append(index.Symbols[ref.Key()], model.UsageRef{
					Symbol:   ref,
					File:     rel,
					Line:     position.Line,
					Column:   position.Column,
					Function: enclosingFunction(ranges, position.Line),
					InTest:   inTest,
					Called:   called[expr.Pos()],
				})
			}

			ast.Inspect(file, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.SelectorExpr:
					selectorSels[node.Sel] = true
					if selection := pkg.TypesInfo.Selections[node]; selection != nil {
						object := selection.Obj()
						receiver := typeBaseName(selection.Recv())
						kind := model.SymbolMethod
						switch object.(type) {
						case *types.Var:
							kind = model.SymbolField
							receiver = fieldDeclaringType(selection.Recv(), selection.Index())
						}
						if function, ok := object.(*types.Func); ok {
							if signature, ok := function.Type().(*types.Signature); ok && signature.Recv() != nil {
								receiver = typeBaseName(signature.Recv().Type())
							}
						}
						if underlying, ok := underline(selection.Recv()).(*types.Interface); ok && underlying != nil {
							kind = model.SymbolInterfaceMethod
						}
						add(object, node.Sel, receiver, kind)
						return true
					}
					if object := pkg.TypesInfo.Uses[node.Sel]; object != nil {
						kind := kindForObject(object)
						add(object, node.Sel, "", kind)
					}
				case *ast.CompositeLit:
					named, structType := compositeStructType(pkg.TypesInfo.Types[node].Type)
					if named == nil || structType == nil {
						return true
					}
					if len(node.Elts) > 0 {
						if _, keyed := node.Elts[0].(*ast.KeyValueExpr); !keyed {
							if object := named.Obj(); object != nil && object.Pkg() != nil && !repoPackages[object.Pkg().Path()] {
								ref := model.SymbolRef{
									Package: object.Pkg().Path(),
									Name:    object.Name(),
									Kind:    model.SymbolType,
								}
								position := pkg.Fset.Position(node.Pos())
								index.UnkeyedLiterals[ref.Key()] = append(index.UnkeyedLiterals[ref.Key()], model.UsageRef{
									Symbol:   ref,
									File:     rel,
									Line:     position.Line,
									Column:   position.Column,
									Function: enclosingFunction(ranges, position.Line),
									InTest:   inTest,
								})
							}
						}
					}
					for _, element := range node.Elts {
						keyValue, ok := element.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						key, ok := keyValue.Key.(*ast.Ident)
						if !ok {
							continue
						}
						for index := 0; index < structType.NumFields(); index++ {
							field := structType.Field(index)
							if field.Name() == key.Name {
								keyedFields[key] = true
								add(field, key, named.Obj().Name(), model.SymbolField)
								break
							}
						}
					}
				case *ast.Ident:
					if selectorSels[node] || keyedFields[node] {
						return true
					}
					if object := pkg.TypesInfo.Uses[node]; object != nil {
						kind := kindForObject(object)
						if kind != model.SymbolUnknown {
							add(object, node, "", kind)
						}
					}
				}
				return true
			})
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

func collectImplementations(pkg *packages.Package, repoPackages map[string]bool, index *model.UsageIndex, repoDir string) {
	interfaces := make(map[string]*types.Interface)
	addInterface := func(value types.Type) {
		if value == nil {
			return
		}
		value = types.Unalias(value)
		if pointer, ok := value.(*types.Pointer); ok {
			value = types.Unalias(pointer.Elem())
		}
		named, ok := value.(*types.Named)
		if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
			return
		}
		if repoPackages[named.Obj().Pkg().Path()] {
			return
		}
		iface, ok := named.Underlying().(*types.Interface)
		if !ok || iface.NumMethods() == 0 {
			return
		}
		interfaces[named.Obj().Pkg().Path()+":"+named.Obj().Name()] = iface
	}
	for _, typeAndValue := range pkg.TypesInfo.Types {
		addInterface(typeAndValue.Type)
	}
	for _, object := range pkg.TypesInfo.Uses {
		if typeName, ok := object.(*types.TypeName); ok {
			addInterface(typeName.Type())
		}
	}
	if len(interfaces) == 0 || pkg.Types == nil || pkg.Types.Scope() == nil {
		return
	}

	for _, name := range pkg.Types.Scope().Names() {
		object, ok := pkg.Types.Scope().Lookup(name).(*types.TypeName)
		if !ok {
			continue
		}
		named, ok := types.Unalias(object.Type()).(*types.Named)
		if !ok {
			continue
		}
		if _, isInterface := named.Underlying().(*types.Interface); isInterface {
			continue
		}
		for key, iface := range interfaces {
			if !types.Implements(named, iface) && !types.Implements(types.NewPointer(named), iface) {
				continue
			}
			position := pkg.Fset.Position(named.Obj().Pos())
			file, err := filepath.Rel(repoDir, position.Filename)
			if err != nil {
				file = position.Filename
			}
			index.Implementations[key] = append(index.Implementations[key], model.UsageRef{
				Symbol: model.SymbolRef{Package: namespacedPackage(key), Name: namespacedName(key), Kind: model.SymbolType},
				File:   filepath.ToSlash(file),
				Line:   position.Line,
				Column: position.Column,
			})
		}
	}
}

func namespacedPackage(key string) string {
	if index := strings.LastIndexByte(key, ':'); index >= 0 {
		return key[:index]
	}
	return key
}

func namespacedName(key string) string {
	if index := strings.LastIndexByte(key, ':'); index >= 0 {
		return key[index+1:]
	}
	return key
}

func kindForObject(object types.Object) model.SymbolKind {
	switch object.(type) {
	case *types.Func:
		return model.SymbolFunc
	case *types.TypeName:
		return model.SymbolType
	case *types.Const:
		return model.SymbolConst
	case *types.Var:
		if object.(*types.Var).IsField() {
			return model.SymbolField
		}
		return model.SymbolVar
	default:
		return model.SymbolUnknown
	}
}

type lineRange struct {
	start int
	end   int
	name  string
}

func functionRanges(fset *token.FileSet, file *ast.File) []lineRange {
	ranges := make([]lineRange, 0)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ranges = append(ranges, lineRange{
			start: fset.Position(fn.Pos()).Line,
			end:   fset.Position(fn.End()).Line,
			name:  fn.Name.Name,
		})
	}
	return ranges
}

func enclosingFunction(ranges []lineRange, line int) string {
	for _, current := range ranges {
		if line >= current.start && line <= current.end {
			return current.name
		}
	}
	return ""
}

func calledPositions(file *ast.File) map[token.Pos]bool {
	called := make(map[token.Pos]bool)
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			called[fun.Pos()] = true
		case *ast.SelectorExpr:
			called[fun.Sel.Pos()] = true
		case *ast.IndexExpr:
			called[fun.X.Pos()] = true
		case *ast.IndexListExpr:
			called[fun.X.Pos()] = true
		}
		return true
	})
	return called
}

func compositeStructType(value types.Type) (*types.Named, *types.Struct) {
	if value == nil {
		return nil, nil
	}
	value = types.Unalias(value)
	if pointer, ok := value.(*types.Pointer); ok {
		value = types.Unalias(pointer.Elem())
	}
	named, ok := value.(*types.Named)
	if !ok {
		return nil, nil
	}
	structType, ok := named.Underlying().(*types.Struct)
	if !ok {
		return nil, nil
	}
	return named, structType
}

func underline(value types.Type) types.Type {
	if value == nil {
		return nil
	}
	value = types.Unalias(value)
	if pointer, ok := value.(*types.Pointer); ok {
		value = types.Unalias(pointer.Elem())
	}
	if named, ok := value.(*types.Named); ok {
		return named.Underlying()
	}
	return value
}

func typeBaseName(value types.Type) string {
	if value == nil {
		return ""
	}
	value = types.Unalias(value)
	switch value := value.(type) {
	case *types.Named:
		return value.Obj().Name()
	case *types.Pointer:
		return typeBaseName(value.Elem())
	case *types.TypeParam:
		return value.Obj().Name()
	case *types.Alias:
		return value.Obj().Name()
	default:
		return ""
	}
}

func fieldDeclaringType(recv types.Type, index []int) string {
	if recv == nil || len(index) == 0 {
		return typeBaseName(recv)
	}
	current := recv
	name := typeBaseName(recv)
	for position, fieldIndex := range index {
		current = types.Unalias(current)
		if pointer, ok := current.(*types.Pointer); ok {
			current = types.Unalias(pointer.Elem())
		}
		if named, ok := current.(*types.Named); ok {
			name = named.Obj().Name()
			current = named.Underlying()
		}
		structType, ok := current.(*types.Struct)
		if !ok || fieldIndex < 0 || fieldIndex >= structType.NumFields() {
			return name
		}
		field := structType.Field(fieldIndex)
		if position == len(index)-1 {
			return name
		}
		current = field.Type()
	}
	return name
}
