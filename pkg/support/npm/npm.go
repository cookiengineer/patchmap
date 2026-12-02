// Package npm generates CycloneDX SBOMs for npm projects without modifying them.
package npm

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// ToolVersion is the pinned @cyclonedx/cyclonedx-npm version used with npx.
const ToolVersion = "7.0.1"

// Adapter implements sbom.Generator for npm.
type Adapter struct {
	ToolVersion string
}

// New creates an npm adapter.
func New() *Adapter {
	return &Adapter{ToolVersion: ToolVersion}
}

// Name implements sbom.Generator.
func (a *Adapter) Name() string { return "npm" }

// Detect implements sbom.Generator.
func (a *Adapter) Detect(_ context.Context, root string) (bool, error) {
	info, err := os.Stat(filepath.Join(root, "package.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return !info.IsDir(), nil
}

// Generate implements sbom.Generator.
func (a *Adapter) Generate(ctx context.Context, root string, opts sbom.Options) (*sbom.Result, error) {
	lockfile := ""
	for _, name := range []string{"package-lock.json", "npm-shrinkwrap.json"} {
		if info, err := os.Stat(filepath.Join(root, name)); err == nil && !info.IsDir() {
			lockfile = filepath.Join(root, name)
			break
		}
	}
	nodeModules := false
	if info, err := os.Stat(filepath.Join(root, "node_modules")); err == nil && info.IsDir() {
		nodeModules = true
	}
	if lockfile == "" && !nodeModules {
		return nil, fmt.Errorf("npm: no package-lock.json/npm-shrinkwrap.json and no node_modules; refusing to run npm install implicitly")
	}

	temp, err := sbom.TempDir(opts, "npm")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)
	outputPath := filepath.Join(temp, "bom.json")

	args := make([]string, 0)
	executable := ""
	if path, err := exec.LookPath("cyclonedx-npm"); err == nil {
		executable = path
	} else {
		if opts.Offline {
			return nil, fmt.Errorf("npm: cyclonedx-npm is not installed and offline mode forbids npx downloads")
		}
		npx, err := exec.LookPath("npx")
		if err != nil {
			return nil, fmt.Errorf("npm: neither cyclonedx-npm nor npx is available: %w", err)
		}
		executable = npx
		version := a.ToolVersion
		if version == "" {
			version = ToolVersion
		}
		args = append(args, "--yes", "@cyclonedx/cyclonedx-npm@"+version)
	}
	if lockfile != "" {
		args = append(args, "--package-lock-only")
	}
	args = append(args,
		"--output-format", "JSON",
		"--spec-version", "1.7",
		"--output-file", outputPath,
	)
	args = append(args, opts.ExtraArgs...)

	command := sbom.Command{
		Name:       "npm",
		Executable: executable,
		Args:       args,
		Dir:        root,
	}
	output, runErr := sbom.RunCommand(ctx, command, opts)
	if runErr != nil {
		return nil, runErr
	}
	model, path, _, readErr := sbom.ReadFirstBOM([]string{outputPath})
	if readErr != nil {
		return nil, fmt.Errorf("npm did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	return &sbom.Result{
		SBOM:    model,
		Path:    path,
		Tool:    "cyclonedx-npm",
		Command: append([]string{executable}, args...),
	}, nil
}
