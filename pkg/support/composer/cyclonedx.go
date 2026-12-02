package composer

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// CycloneDXGenerator runs the cyclonedx-php-composer Composer plugin.
type CycloneDXGenerator struct{}

// NewCycloneDX creates a Composer CycloneDX adapter.
func NewCycloneDX() *CycloneDXGenerator { return &CycloneDXGenerator{} }

// Name implements sbom.Generator.
func (g *CycloneDXGenerator) Name() string { return "cyclonedx-composer" }

// Detect implements sbom.Generator.
func (g *CycloneDXGenerator) Detect(_ context.Context, root string) (bool, error) {
	return fileExists(filepath.Join(root, "composer.json"))
}

// Generate implements sbom.Generator.
func (g *CycloneDXGenerator) Generate(ctx context.Context, root string, opts sbom.Options) (*sbom.Result, error) {
	composer, err := exec.LookPath("composer")
	if err != nil {
		return nil, fmt.Errorf("cyclonedx-composer: composer is not installed: %w", err)
	}
	temp, err := sbom.TempDir(opts, "composer")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)
	outputPath := filepath.Join(temp, "bom.json")

	args := []string{
		"--no-interaction",
		"CycloneDX:make-sbom",
		"--output-format=JSON",
		"--spec-version=1.7",
		"--output-file=" + outputPath,
	}
	args = append(args, opts.ExtraArgs...)
	command := sbom.Command{
		Name:       "composer",
		Executable: composer,
		Args:       args,
		Dir:        root,
	}
	if opts.Offline {
		command.Env = []string{"COMPOSER_DISABLE_NETWORK=1"}
	}
	output, runErr := sbom.RunCommand(ctx, command, opts)
	if runErr != nil {
		return nil, runErr
	}
	model, path, _, readErr := sbom.ReadFirstBOM([]string{outputPath})
	if readErr != nil {
		return nil, fmt.Errorf("cyclonedx-php-composer did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	return &sbom.Result{
		SBOM:    model,
		Path:    path,
		Tool:    "cyclonedx-php-composer",
		Command: append([]string{composer}, args...),
	}, nil
}
