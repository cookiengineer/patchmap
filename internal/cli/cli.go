// Package cli implements the patchmap command line interface.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/cookiengineer/patchmap/internal/app"
	"github.com/cookiengineer/patchmap/internal/cdx"
	"github.com/cookiengineer/patchmap/internal/config"
	"github.com/cookiengineer/patchmap/pkg/model"
)

// Version is the user-visible version string.
var Version = "dev"

// Run executes the CLI and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "version":
		fmt.Fprintln(stdout, Version)
		return 0
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "sbom":
		return runSBOM(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "lint":
		return runLint(args[1:], stdout, stderr)
	case "lsp":
		return runLSP(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(writer io.Writer) {
	fmt.Fprint(writer, `patchmap - dependency upgrade compatibility analysis

Usage:
  patchmap version
  patchmap doctor
  patchmap sbom [flags] <path>
  patchmap inspect <module>@<version>
  patchmap diff [flags] <module> <from> <to>
  patchmap scan [flags] <path>
  patchmap lint [flags] <path>
  patchmap lsp <profiles|symbols|references> [flags]

Commands:
  version   Print the patchmap version
  doctor    Check cache, proxy, and environment configuration
  sbom      Generate a CycloneDX SBOM for a supported ecosystem
  inspect   Print the exported API snapshot of a module release
  diff      Compare exported APIs of two module releases
  scan      Analyse upgrade candidates for a repository or SBOM
  lint      Report source locations that block an upgrade
  lsp       Language-server symbol and usage inspection

Run "patchmap <command> --help" for command-specific flags.
`)
}

func addCommonFlags(set *flag.FlagSet, cfg *config.Config) {
	set.StringVar(&cfg.CacheDir, "cache-dir", cfg.CacheDir, "cache directory")
	set.BoolVar(&cfg.Offline, "offline", cfg.Offline, "use only cached data")
	set.StringVar(&cfg.GOOS, "goos", cfg.GOOS, "target operating system")
	set.StringVar(&cfg.GOARCH, "goarch", cfg.GOARCH, "target architecture")
	set.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "overall command timeout")
}

func commandContext(cfg config.Config) (context.Context, context.CancelFunc) {
	if cfg.Timeout <= 0 {
		return context.WithCancel(context.Background())
	}
	return context.WithTimeout(context.Background(), cfg.Timeout)
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("doctor", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	if err := set.Parse(args); err != nil {
		return 2
	}
	engine, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "doctor: %v\n", err)
		return 3
	}
	fmt.Fprintf(stdout, "patchmap: %s\n", Version)
	fmt.Fprintf(stdout, "cache: %s\n", engine.Cache.Root())
	fmt.Fprintf(stdout, "goos/goarch: %s/%s\n", cfg.GOOS, cfg.GOARCH)
	fmt.Fprintf(stdout, "goproxy: %s\n", cfg.GoProxy)
	fmt.Fprintf(stdout, "osv: %s\n", cfg.OSVURL)
	fmt.Fprintf(stdout, "offline: %t\n", cfg.Offline)
	if engine.Ecosystems != nil {
		names := engine.Ecosystems.Names()
		sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
		values := make([]string, 0, len(names))
		for _, name := range names {
			values = append(values, string(name))
		}
		fmt.Fprintf(stdout, "ecosystems: %s\n", strings.Join(values, ", "))
	}
	if engine.SBOMs != nil {
		fmt.Fprintf(stdout, "sbom generators: %s\n", strings.Join(engine.SBOMs.Names(), ", "))
	}
	for _, name := range []string{"go", "git"} {
		if path, err := findExecutable(name); err == nil {
			fmt.Fprintf(stdout, "%s: %s\n", name, path)
		} else {
			fmt.Fprintf(stdout, "%s: not found\n", name)
		}
	}
	return 0
}

func runSBOM(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("sbom", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	formatValue := set.String("format", "json", "output format: json or xml")
	output := set.String("output", "-", "output file, or - for stdout")
	mode := set.String("mode", "mod", "SBOM mode (only mod is supported)")
	generator := set.String("generator", "auto", "SBOM generator: auto, go, maven, gradle, npm, python, cargo, nuget, composer, gem, cyclonedx-*")
	locate := set.Bool("locate", false, "locate existing SBOM files instead of generating one")
	if err := set.Parse(args); err != nil {
		return 2
	}
	if *mode != "mod" {
		fmt.Fprintf(stderr, "sbom: unsupported mode %q\n", *mode)
		return 2
	}
	path := "."
	if set.NArg() > 0 {
		path = set.Arg(0)
	}
	format, err := cdx.ParseFormat(*formatValue)
	if err != nil {
		fmt.Fprintf(stderr, "sbom: %v\n", err)
		return 2
	}
	ctx, cancel := commandContext(cfg)
	defer cancel()
	engine, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "sbom: %v\n", err)
		return 3
	}
	if *locate {
		candidates, err := engine.LocateSBOMs(ctx, path)
		if err != nil {
			fmt.Fprintf(stderr, "sbom: %v\n", err)
			return 3
		}
		if strings.EqualFold(*formatValue, "json") {
			encoder := json.NewEncoder(stdout)
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(candidates); err != nil {
				return 3
			}
			return 0
		}
		for _, candidate := range candidates {
			fresh := "stale"
			if candidate.Fresh {
				fresh = "fresh"
			}
			tool := candidate.Tool
			if tool == "" {
				tool = "unknown"
			}
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\n", candidate.Path, candidate.Format, tool, fresh, candidate.Modified.Format(time.RFC3339))
			if candidate.Warning != "" {
				fmt.Fprintf(stdout, "  warning: %s\n", candidate.Warning)
			}
		}
		return 0
	}
	result, err := engine.GenerateSBOMWith(ctx, path, *generator)
	if err != nil {
		fmt.Fprintf(stderr, "sbom: %v\n", err)
		return 3
	}
	for _, warning := range result.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	sbom := result.SBOM
	writer := stdout
	var file *os.File
	if *output != "-" {
		file, err = os.Create(*output)
		if err != nil {
			fmt.Fprintf(stderr, "sbom: %v\n", err)
			return 3
		}
		defer file.Close()
		writer = file
	}
	if err := cdx.Encode(writer, sbom, format); err != nil {
		fmt.Fprintf(stderr, "sbom: %v\n", err)
		return 3
	}
	return 0
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("inspect", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	packageFilter := set.String("package", "", "only include this import path")
	ecosystem := set.String("ecosystem", string(model.EcosystemGo), "ecosystem: go, cargo, nuget, composer, gem")
	if err := set.Parse(args); err != nil {
		return 2
	}
	if set.NArg() != 1 {
		fmt.Fprintln(stderr, "inspect: expected <module>@<version>")
		return 2
	}
	modulePath, version, err := splitModuleVersion(set.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 2
	}
	ctx, cancel := commandContext(cfg)
	defer cancel()
	engine, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 3
	}
	snapshot, err := engine.InspectEcosystem(ctx, model.Ecosystem(strings.ToLower(*ecosystem)), modulePath, version)
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 3
	}
	if *packageFilter != "" {
		filtered := snapshot.Packages[:0]
		for _, pkg := range snapshot.Packages {
			if pkg.ImportPath == *packageFilter {
				filtered = append(filtered, pkg)
			}
		}
		snapshot.Packages = filtered
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(snapshot); err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 3
	}
	return 0
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("diff", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	format := set.String("format", "text", "output format: text, json, or md")
	ecosystem := set.String("ecosystem", string(model.EcosystemGo), "ecosystem: go, cargo, nuget, composer, gem")
	if err := set.Parse(args); err != nil {
		return 2
	}
	if set.NArg() != 3 {
		fmt.Fprintln(stderr, "diff: expected <module> <from> <to>")
		return 2
	}
	modulePath := set.Arg(0)
	from := set.Arg(1)
	to := set.Arg(2)
	ctx, cancel := commandContext(cfg)
	defer cancel()
	engine, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return 3
	}
	apiDiff, err := engine.DiffEcosystem(ctx, model.Ecosystem(strings.ToLower(*ecosystem)), modulePath, from, to)
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return 3
	}
	switch *format {
	case "json":
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(apiDiff); err != nil {
			return 3
		}
	case "md", "markdown":
		printDiffMarkdown(stdout, apiDiff)
	default:
		printDiffText(stdout, apiDiff)
	}
	return 0
}

func runScan(args []string, stdout, stderr io.Writer) int {
	cfg := config.Default()
	set := flag.NewFlagSet("scan", flag.ContinueOnError)
	set.SetOutput(stderr)
	addCommonFlags(set, &cfg)
	sbomPath := set.String("sbom", "", "existing CycloneDX SBOM file, or auto")
	repoDir := set.String("repo", "", "repository directory for usage analysis (with --sbom)")
	generator := set.String("generator", "auto", "SBOM generator when no --sbom is supplied: auto, go, maven, gradle, npm, python, cargo, nuget, composer, gem, cyclonedx-*")
	targets := make(map[string]string)
	set.Func("to", "candidate version to scan, as module@version (repeatable)", func(value string) error {
		modulePath, version, err := splitModuleVersion(value)
		if err != nil {
			return err
		}
		targets[modulePath] = version
		return nil
	})
	format := set.String("format", "text", "output format: text, json, or md")
	failOn := set.String("fail-on", "none", "exit 1 on: none, breaking, or vulnerability")
	includeTests := set.Bool("include-tests", false, "include test files in usage analysis")
	includePrerelease := set.Bool("include-prerelease", false, "include prerelease versions")
	securityOnly := set.Bool("security-only", false, "only recommend vulnerability fixes")
	if err := set.Parse(args); err != nil {
		return 2
	}
	switch *failOn {
	case "", "none", "breaking", "vulnerability":
	default:
		fmt.Fprintf(stderr, "scan: unsupported --fail-on value %q\n", *failOn)
		return 2
	}
	path := "."
	if set.NArg() > 0 {
		path = set.Arg(0)
	}
	ctx, cancel := commandContext(cfg)
	defer cancel()
	engine, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return 3
	}

	var sbom *model.SBOM
	analysisDir := path
	switch {
	case *sbomPath != "" && !strings.EqualFold(*sbomPath, "auto"):
		sbom, err = readSBOM(*sbomPath)
		if err != nil {
			fmt.Fprintf(stderr, "scan: %v\n", err)
			return 3
		}
		analysisDir = *repoDir
	default:
		result, err := engine.GenerateSBOMWith(ctx, path, *generator)
		if err != nil {
			fmt.Fprintf(stderr, "scan: %v\n", err)
			return 3
		}
		for _, warning := range result.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", warning)
		}
		sbom = result.SBOM
	}
	report, err := engine.Scan(ctx, sbom, analysisDir, app.ScanOptions{
		IncludeTests:      *includeTests,
		IncludePrerelease: *includePrerelease,
		SecurityOnly:      *securityOnly,
		Targets:           targets,
	})
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return 3
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	switch *format {
	case "json":
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			return 3
		}
	case "md", "markdown":
		printReportMarkdown(stdout, report)
	default:
		printReportText(stdout, report)
	}
	if policyViolation(report, *failOn) {
		return 1
	}
	return 0
}

func readSBOM(path string) (*model.SBOM, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	format := cdx.FormatJSON
	if trimmed := strings.TrimSpace(string(data)); strings.HasPrefix(trimmed, "<") {
		format = cdx.FormatXML
	}
	return cdx.Decode(bytes.NewReader(data), format)
}

func splitModuleVersion(value string) (string, string, error) {
	index := strings.LastIndexByte(value, '@')
	if index <= 0 || index == len(value)-1 {
		return "", "", fmt.Errorf("expected <module>@<version>, got %q", value)
	}
	return value[:index], value[index+1:], nil
}

func policyViolation(report *model.Report, failOn string) bool {
	switch failOn {
	case "", "none":
		return false
	case "breaking":
		for _, component := range report.Components {
			for _, recommendation := range component.Recommendations {
				if recommendation.Verdict == model.VerdictIncompatible {
					return true
				}
			}
		}
	case "vulnerability":
		for _, finding := range report.Findings {
			if finding.Reachability == model.ReachabilityUsed || finding.Reachability == model.ReachabilityImported {
				return true
			}
		}
	default:
		return false
	}
	return false
}

func findExecutable(name string) (string, error) {
	return exec.LookPath(name)
}
