package cargo

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// CycloneDXGenerator runs cargo-cyclonedx.
type CycloneDXGenerator struct{}

// NewCycloneDX creates a cargo-cyclonedx adapter.
func NewCycloneDX() *CycloneDXGenerator { return &CycloneDXGenerator{} }

// Name implements sbom.Generator.
func (g *CycloneDXGenerator) Name() string { return "cyclonedx-cargo" }

// Detect implements sbom.Generator.
func (g *CycloneDXGenerator) Detect(_ context.Context, root string) (bool, error) {
	return fileExists(filepath.Join(root, "Cargo.toml"))
}

// Generate implements sbom.Generator.
func (g *CycloneDXGenerator) Generate(ctx context.Context, root string, opts sbom.Options) (*sbom.Result, error) {
	manifestPath := filepath.Join(root, "Cargo.toml")
	if _, err := os.Stat(manifestPath); err != nil {
		return nil, fmt.Errorf("cargo-cyclonedx: %w", err)
	}
	name := fmt.Sprintf("patchmap-bom-%d", time.Now().UnixNano())
	executable, prefix := cargoCycloneDXExecutable()
	if executable == "" {
		return nil, fmt.Errorf("cargo-cyclonedx: neither cargo-cyclonedx nor cargo is available")
	}
	args := append([]string(nil), prefix...)
	args = append(args,
		"--format", "json",
		"--spec-version", "1.5",
		"--manifest-path", manifestPath,
		"--override-filename", name,
	)
	args = append(args, opts.ExtraArgs...)

	command := sbom.Command{
		Name:       "cargo-cyclonedx",
		Executable: executable,
		Args:       args,
		Dir:        root,
	}
	if opts.Offline {
		command.Env = []string{"CARGO_NET_OFFLINE=true"}
	}
	output, runErr := sbom.RunCommand(ctx, command, opts)
	if runErr != nil {
		return nil, runErr
	}

	paths := []string{
		filepath.Join(root, name+".json"),
		filepath.Join(root, name),
	}
	model, path, _, readErr := sbom.ReadFirstBOM(paths)
	for _, candidate := range paths {
		_ = os.Remove(candidate)
	}
	if readErr != nil {
		return nil, fmt.Errorf("cargo-cyclonedx did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	return &sbom.Result{
		SBOM:           model,
		Path:           path,
		Tool:           "cargo-cyclonedx",
		Command:        append([]string{executable}, args...),
		WroteWorkspace: true,
		Warnings:       []string{"cargo-cyclonedx writes a temporary BOM next to Cargo.toml; it was removed after reading"},
	}, nil
}

func cargoCycloneDXExecutable() (string, []string) {
	if path, err := exec.LookPath("cargo-cyclonedx"); err == nil {
		return path, []string{"cyclonedx"}
	}
	if path, err := exec.LookPath("cargo"); err == nil {
		return path, []string{"cyclonedx"}
	}
	return "", nil
}
