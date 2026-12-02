package ruby

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// CycloneDXGenerator runs the cyclonedx-ruby gem.
type CycloneDXGenerator struct{}

// NewCycloneDX creates a Ruby CycloneDX adapter.
func NewCycloneDX() *CycloneDXGenerator { return &CycloneDXGenerator{} }

// Name implements sbom.Generator.
func (g *CycloneDXGenerator) Name() string { return "cyclonedx-ruby" }

// Detect implements sbom.Generator.
func (g *CycloneDXGenerator) Detect(ctx context.Context, root string) (bool, error) {
	return NewManifest().Detect(ctx, root)
}

// Generate implements sbom.Generator.
func (g *CycloneDXGenerator) Generate(ctx context.Context, root string, opts sbom.Options) (*sbom.Result, error) {
	executable, err := exec.LookPath("cyclonedx-ruby")
	if err != nil {
		return nil, fmt.Errorf("cyclonedx-ruby: tool is not installed: %w", err)
	}
	temp, err := sbom.TempDir(opts, "ruby")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)
	outputPath := filepath.Join(temp, "bom.json")

	args := []string{
		"-p", root,
		"-o", outputPath,
		"-f", "json",
		"-s", "1.7",
	}
	args = append(args, opts.ExtraArgs...)
	command := sbom.Command{
		Name:       "cyclonedx-ruby",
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
		return nil, fmt.Errorf("cyclonedx-ruby did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	return &sbom.Result{
		SBOM:    model,
		Path:    path,
		Tool:    "cyclonedx-ruby",
		Command: append([]string{executable}, args...),
	}, nil
}
