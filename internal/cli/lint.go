package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/internal/app"
	"github.com/cookiengineer/patchmap/internal/config"
	"github.com/cookiengineer/patchmap/internal/lint"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/lsp"
)

func runLint(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("lint", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	targets := make(map[string]string)
	set.Func("to", "candidate version to lint against, as module@version (repeatable)", func(value string) error {
		modulePath, version, err := splitModuleVersion(value)
		if err != nil {
			return err
		}
		targets[modulePath] = version
		return nil
	})
	sbomPath := set.String("sbom", "", "existing CycloneDX SBOM file, or auto")
	repoDir := set.String("repo", "", "repository directory for usage analysis (with --sbom)")
	generator := set.String("generator", "auto", "SBOM generator when no --sbom is supplied")
	security := set.Bool("security", false, "include reachable vulnerability diagnostics")
	includeTests := set.Bool("include-tests", false, "include test files in usage analysis")
	format := set.String("format", "text", "output format: text, json, github")
	failOn := set.String("fail-on", "error", "exit 1 on: none, warning, or error")
	profileName := set.String("profile", "", "LSP profile for source-pair linting")
	fromSource := set.String("from-source", "", "current dependency source directory for LSP linting")
	toSource := set.String("to-source", "", "candidate dependency source directory for LSP linting")
	module := set.String("module", "", "module/package identity for LSP linting")
	currentVersion := set.String("current-version", "current", "current version label for LSP linting")
	candidateVersion := set.String("candidate-version", "candidate", "candidate version label for LSP linting")
	if err := set.Parse(args); err != nil {
		return 2
	}
	switch strings.ToLower(*failOn) {
	case "", "none", "warning", "warn", "error", "errors":
	default:
		fmt.Fprintf(stderr, "lint: unsupported --fail-on value %q\n", *failOn)
		return 2
	}
	path := "."
	if set.NArg() > 0 {
		path = set.Arg(0)
	}
	ctx, cancel := commandContext(cfg)
	defer cancel()

	if *profileName != "" || *fromSource != "" || *toSource != "" {
		if *profileName == "" || *fromSource == "" || *toSource == "" {
			fmt.Fprintln(stderr, "lint: --profile, --from-source, and --to-source must be used together")
			return 2
		}
		profile, ok := lsp.ProfileByName(*profileName)
		if !ok {
			fmt.Fprintf(stderr, "lint: unknown LSP profile %q\n", *profileName)
			return 2
		}
		fromDir := absoluteFrom(path, *fromSource)
		toDir := absoluteFrom(path, *toSource)
		if *module == "" {
			*module = lsp.ModuleName(fromDir, profile)
			if *module == "" || *module == "." {
				*module = filepath.Base(fromDir)
			}
		}
		diagnostics, err := lint.LSP(ctx, lint.LSPOptions{
			Profile:          profile,
			RepoDir:          path,
			Component:        model.Component{Ecosystem: profile.Ecosystem, Module: *module},
			CurrentVersion:   *currentVersion,
			CandidateVersion: *candidateVersion,
			CurrentSource:    &model.Source{Component: model.Component{Ecosystem: profile.Ecosystem, Module: *module, Version: *currentVersion}, Dir: fromDir},
			CandidateSource:  &model.Source{Component: model.Component{Ecosystem: profile.Ecosystem, Module: *module, Version: *candidateVersion}, Dir: toDir},
			IncludeTests:     *includeTests,
			ProviderOptions:  lsp.Options{CacheDir: cfg.CacheDir, Timeout: cfg.Timeout},
		})
		if err != nil {
			fmt.Fprintf(stderr, "lint: %v\n", err)
			return 3
		}
		return writeDiagnostics(stdout, diagnostics, *format, *failOn)
	}

	engine, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "lint: %v\n", err)
		return 3
	}

	var sbomValue *model.SBOM
	analysisDir := path
	if *sbomPath != "" && !strings.EqualFold(*sbomPath, "auto") {
		sbomValue, err = readSBOM(*sbomPath)
		if err != nil {
			fmt.Fprintf(stderr, "lint: %v\n", err)
			return 3
		}
		analysisDir = *repoDir
	} else {
		result, err := engine.GenerateSBOMWith(ctx, path, *generator)
		if err != nil {
			fmt.Fprintf(stderr, "lint: %v\n", err)
			return 3
		}
		for _, warning := range result.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", warning)
		}
		sbomValue = result.SBOM
	}

	report, err := engine.Scan(ctx, sbomValue, analysisDir, app.ScanOptions{
		IncludeTests: *includeTests,
		Targets:      targets,
	})
	if err != nil {
		fmt.Fprintf(stderr, "lint: %v\n", err)
		return 3
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	diagnostics := lint.FromReport(report, lint.Options{
		Security: *security,
		FailOn:   *failOn,
		Targets:  targets,
	})

	return writeDiagnostics(stdout, diagnostics, *format, *failOn)
}

func writeDiagnostics(stdout io.Writer, diagnostics []model.Diagnostic, format, failOn string) int {
	switch strings.ToLower(format) {
	case "json":
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(diagnostics); err != nil {
			return 3
		}
	case "github", "gha":
		for _, diagnostic := range diagnostics {
			fmt.Fprintln(stdout, githubDiagnostic(diagnostic))
		}
	default:
		for _, diagnostic := range diagnostics {
			fmt.Fprintln(stdout, textDiagnostic(diagnostic))
		}
	}
	if lint.HasFailures(diagnostics, failOn) {
		return 1
	}
	return 0
}

func absoluteFrom(root, value string) string {
	if filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(root, value)
}

func textDiagnostic(diagnostic model.Diagnostic) string {
	location := diagnostic.File
	if diagnostic.Line > 0 {
		location += fmt.Sprintf(":%d", diagnostic.Line)
		if diagnostic.Column > 0 {
			location += fmt.Sprintf(":%d", diagnostic.Column)
		}
	}
	message := diagnostic.Message
	if diagnostic.Old != "" || diagnostic.New != "" {
		message += fmt.Sprintf(" [old: %s; new: %s]", diagnostic.Old, diagnostic.New)
	}
	return fmt.Sprintf("%s: %s [%s] %s", location, diagnostic.Severity, diagnostic.Code, message)
}

func githubDiagnostic(diagnostic model.Diagnostic) string {
	level := "warning"
	if diagnostic.Severity == lint.SeverityError {
		level = "error"
	}
	properties := fmt.Sprintf("file=%s,line=%d,col=%d,title=%s", escapeGitHub(diagnostic.File), diagnostic.Line, diagnostic.Column, escapeGitHub(diagnostic.Code))
	return fmt.Sprintf("::%s %s::%s", level, properties, escapeGitHub(diagnostic.Message))
}

func escapeGitHub(value string) string {
	replacer := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
	return replacer.Replace(value)
}
