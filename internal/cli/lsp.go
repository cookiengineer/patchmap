package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/internal/config"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
	"github.com/cookiengineer/patchmap/pkg/support/lsp"
)

func runLSP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "lsp: expected profiles, symbols, references, or hover")
		return 2
	}
	switch args[0] {
	case "profiles":
		return runLSPProfiles(args[1:], stdout, stderr)
	case "symbols":
		return runLSPSymbols(args[1:], stdout, stderr)
	case "references":
		return runLSPReferences(args[1:], stdout, stderr)
	case "hover":
		return runLSPHover(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "lsp: unknown subcommand %q\n", args[0])
		return 2
	}
}

func runLSPProfiles(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("lsp profiles", flag.ContinueOnError)
	set.SetOutput(stderr)
	format := set.String("format", "text", "output format: text or json")
	if err := set.Parse(args); err != nil {
		return 2
	}
	profiles := lsp.BuiltinProfiles()
	if strings.EqualFold(*format, "json") {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(profiles); err != nil {
			return 3
		}
		return 0
	}
	for _, profile := range profiles {
		available := "missing"
		if profile.Available() {
			available = "available"
		}
		experimental := ""
		if profile.Experimental {
			experimental = " experimental"
		}
		fmt.Fprintf(stdout, "%-12s %-8s %-24s %-10s%s\n", profile.Name, profile.Ecosystem, profile.Command, available, experimental)
	}
	return 0
}

func runLSPSymbols(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("lsp symbols", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	profileName := set.String("profile", "", "language profile: go, java, javascript, typescript, python, rust, csharp, php, ruby")
	module := set.String("module", "", "module/package identity for symbol keys")
	format := set.String("format", "json", "output format: json or text")
	includeTests := set.Bool("include-tests", false, "include test files")
	if err := set.Parse(args); err != nil {
		return 2
	}
	path := "."
	if set.NArg() > 0 {
		path = set.Arg(0)
	}
	profile, err := resolveProfile(*profileName, path)
	if err != nil {
		fmt.Fprintf(stderr, "lsp symbols: %v\n", err)
		return 2
	}
	if *module == "" {
		*module = lsp.ModuleName(path, profile)
	}
	provider := &lsp.Provider{
		Profile: profile,
		Options: lsp.Options{CacheDir: cfg.CacheDir, Timeout: cfg.Timeout},
	}
	ctx, cancel := commandContext(cfg)
	defer cancel()
	snapshot, err := provider.ExtractSymbols(ctx, &model.Source{
		Component: model.Component{Ecosystem: profile.Ecosystem, Module: *module, Version: "local"},
		Dir:       path,
	}, support.SnapshotOptions{
		GOOS:         cfg.GOOS,
		GOARCH:       cfg.GOARCH,
		IncludeTests: *includeTests,
		ModulePath:   *module,
	})
	if err != nil {
		fmt.Fprintf(stderr, "lsp symbols: %v\n", err)
		return 3
	}
	if strings.EqualFold(*format, "json") {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(snapshot); err != nil {
			return 3
		}
		return 0
	}
	for _, pkg := range snapshot.Packages {
		fmt.Fprintln(stdout, pkg.ImportPath)
		for _, symbol := range pkg.Symbols {
			fmt.Fprintf(stdout, "  %-16s %s\n", symbol.Ref.Kind, symbol.Ref.Key())
		}
	}
	return 0
}

func runLSPReferences(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("lsp references", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	profileName := set.String("profile", "", "language profile")
	file := set.String("file", "", "declaration file")
	line := set.Int("line", 0, "declaration line (1-based)")
	column := set.Int("column", 0, "declaration column (1-based)")
	symbolName := set.String("symbol", "", "symbol name for report keys")
	packageName := set.String("package", "", "symbol package for report keys")
	format := set.String("format", "json", "output format: json or text")
	if err := set.Parse(args); err != nil {
		return 2
	}
	repo := "."
	if set.NArg() > 0 {
		repo = set.Arg(0)
	}
	if *file == "" || *line <= 0 || *column <= 0 {
		fmt.Fprintln(stderr, "lsp references: --file, --line, and --column are required")
		return 2
	}
	profile, err := resolveProfile(*profileName, repo)
	if err != nil {
		fmt.Fprintf(stderr, "lsp references: %v\n", err)
		return 2
	}
	if *symbolName == "" {
		*symbolName = strings.TrimSuffix(filepath.Base(*file), filepath.Ext(*file))
	}
	if *packageName == "" {
		*packageName = lsp.ModuleName(repo, profile)
	}
	provider := &lsp.Provider{Profile: profile, Options: lsp.Options{CacheDir: cfg.CacheDir, Timeout: cfg.Timeout}}
	ctx, cancel := commandContext(cfg)
	defer cancel()
	index, err := provider.AnalyzeUsage(ctx, &model.Repository{Dir: repo, ModulePath: *packageName}, support.UsageOptions{
		Declarations: []support.Declaration{{
			Symbol: model.SymbolRef{Package: *packageName, Name: *symbolName, Kind: model.SymbolUnknown},
			File:   *file,
			Line:   *line,
			Column: *column,
		}},
	})
	if err != nil {
		fmt.Fprintf(stderr, "lsp references: %v\n", err)
		return 3
	}
	if strings.EqualFold(*format, "json") {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(index); err != nil {
			return 3
		}
		return 0
	}
	for key, usages := range index.Symbols {
		fmt.Fprintln(stdout, key)
		for _, usage := range usages {
			fmt.Fprintf(stdout, "  %s:%d:%d\n", usage.File, usage.Line, usage.Column)
		}
	}
	for _, warning := range index.LoadErrors {
		fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	return 0
}

func runLSPHover(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("lsp hover", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	profileName := set.String("profile", "", "language profile")
	file := set.String("file", "", "source file")
	line := set.Int("line", 0, "line (1-based)")
	column := set.Int("column", 0, "column (1-based)")
	if err := set.Parse(args); err != nil {
		return 2
	}
	root := "."
	if set.NArg() > 0 {
		root = set.Arg(0)
	}
	if *file == "" || *line <= 0 || *column <= 0 {
		fmt.Fprintln(stderr, "lsp hover: --file, --line, and --column are required")
		return 2
	}
	profile, err := resolveProfile(*profileName, root)
	if err != nil {
		fmt.Fprintf(stderr, "lsp hover: %v\n", err)
		return 2
	}
	ctx, cancel := commandContext(cfg)
	defer cancel()
	session, err := lsp.StartSession(ctx, profile, root, lsp.Options{CacheDir: cfg.CacheDir, Timeout: cfg.Timeout})
	if err != nil {
		fmt.Fprintf(stderr, "lsp hover: %v\n", err)
		return 3
	}
	defer session.Close(context.Background())
	content, err := readFile(*file)
	if err != nil {
		fmt.Fprintf(stderr, "lsp hover: %v\n", err)
		return 3
	}
	if err := session.LSP().DidOpen(ctx, *file, profile.LanguageID, string(content)); err != nil {
		fmt.Fprintf(stderr, "lsp hover: %v\n", err)
		return 3
	}
	text, _, err := session.LSP().Hover(ctx, *file, lsp.Position{Line: *line - 1, Character: *column - 1})
	if err != nil {
		fmt.Fprintf(stderr, "lsp hover: %v\n", err)
		return 3
	}
	fmt.Fprintln(stdout, text)
	return 0
}

func resolveProfile(name, root string) (lsp.Profile, error) {
	if name != "" {
		profile, ok := lsp.ProfileByName(name)
		if !ok {
			return lsp.Profile{}, fmt.Errorf("unknown profile %q", name)
		}
		return profile, nil
	}
	detected := lsp.DetectProfiles(root)
	if len(detected) == 0 {
		return lsp.Profile{}, fmt.Errorf("no LSP profile detected for %s", root)
	}
	for _, preferred := range []string{"go", "typescript", "javascript", "java", "python", "rust", "csharp", "php", "ruby"} {
		for _, profile := range detected {
			if profile.Name == preferred {
				return profile, nil
			}
		}
	}
	return detected[0], nil
}

func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}
