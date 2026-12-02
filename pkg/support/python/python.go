// Package python generates CycloneDX SBOMs for Python projects without modifying them.
package python

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// Adapter implements sbom.Generator for Python environments and lockfiles.
type Adapter struct{}

// New creates a Python adapter.
func New() *Adapter { return &Adapter{} }

// Name implements sbom.Generator.
func (a *Adapter) Name() string { return "python" }

// Detect implements sbom.Generator.
func (a *Adapter) Detect(_ context.Context, root string) (bool, error) {
	for _, name := range []string{"pyproject.toml", "poetry.lock", "Pipfile.lock", "Pipfile", "setup.py", ".venv", "venv"} {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			return true, nil
		}
	}
	matches, _ := filepath.Glob(filepath.Join(root, "requirements*.txt"))
	return len(matches) > 0, nil
}

// Generate implements sbom.Generator.
func (a *Adapter) Generate(ctx context.Context, root string, opts sbom.Options) (*sbom.Result, error) {
	executable, prefix, err := pythonTool()
	if err != nil {
		return nil, err
	}
	temp, err := sbom.TempDir(opts, "python")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)
	outputPath := filepath.Join(temp, "bom.json")

	mode, input := pythonMode(root)
	args := append(append([]string(nil), prefix...), mode)
	if input != "" {
		switch mode {
		case "requirements", "environment":
			args = append(args, input)
		case "poetry", "pipenv":
			// These subcommands discover their own manifest in the working directory.
		}
	}
	args = append(args,
		"--output-format", "JSON",
		"--spec-version", "1.7",
		"--output-file", outputPath,
	)
	args = append(args, opts.ExtraArgs...)

	command := sbom.Command{
		Name:       "python",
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
		return nil, fmt.Errorf("python did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	return &sbom.Result{
		SBOM:    model,
		Path:    path,
		Tool:    "cyclonedx-py",
		Command: append([]string{executable}, args...),
	}, nil
}

func pythonTool() (string, []string, error) {
	if path, err := exec.LookPath("cyclonedx-py"); err == nil {
		return path, nil, nil
	}
	for _, name := range []string{"python3", "python"} {
		if path, err := exec.LookPath(name); err == nil {
			return path, []string{"-m", "cyclonedx_py"}, nil
		}
	}
	return "", nil, fmt.Errorf("python: cyclonedx-py is not installed")
}

func pythonMode(root string) (mode, input string) {
	if info, err := os.Stat(filepath.Join(root, "poetry.lock")); err == nil && !info.IsDir() {
		return "poetry", ""
	}
	if info, err := os.Stat(filepath.Join(root, "Pipfile.lock")); err == nil && !info.IsDir() {
		return "pipenv", ""
	}
	matches, _ := filepath.Glob(filepath.Join(root, "requirements*.txt"))
	if len(matches) > 0 {
		sort.Strings(matches)
		return "requirements", matches[0]
	}
	for _, dir := range []string{".venv", "venv"} {
		for _, python := range []string{"bin/python", "bin/python3", "Scripts/python.exe"} {
			path := filepath.Join(root, dir, filepath.FromSlash(python))
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				return "environment", path
			}
		}
	}
	if value := os.Getenv("VIRTUAL_ENV"); value != "" {
		return "environment", ""
	}
	return "environment", ""
}
