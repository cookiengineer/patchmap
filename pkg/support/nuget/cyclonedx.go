package nuget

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

// CycloneDXGenerator runs the CycloneDX .NET global tool.
type CycloneDXGenerator struct{}

// NewCycloneDX creates a .NET CycloneDX adapter.
func NewCycloneDX() *CycloneDXGenerator { return &CycloneDXGenerator{} }

// Name implements sbom.Generator.
func (g *CycloneDXGenerator) Name() string { return "cyclonedx-dotnet" }

// Detect implements sbom.Generator.
func (g *CycloneDXGenerator) Detect(ctx context.Context, root string) (bool, error) {
	return NewManifest().Detect(ctx, root)
}

// Generate implements sbom.Generator.
func (g *CycloneDXGenerator) Generate(ctx context.Context, root string, opts sbom.Options) (*sbom.Result, error) {
	executable, prefix := dotnetCycloneDXExecutable()
	if executable == "" {
		return nil, fmt.Errorf("cyclonedx-dotnet: neither dotnet-CycloneDX nor dotnet is available")
	}
	temp, err := sbom.TempDir(opts, "nuget")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)

	target := projectTarget(root)
	args := append([]string(nil), prefix...)
	args = append(args,
		target,
		"-o", temp,
		"-fn", "bom.json",
		"-F", "Json",
		"-spv", "1.7",
	)
	if opts.Offline {
		args = append(args, "-dpr")
	}
	args = append(args, opts.ExtraArgs...)

	command := sbom.Command{
		Name:       "cyclonedx-dotnet",
		Executable: executable,
		Args:       args,
		Dir:        root,
	}
	output, runErr := sbom.RunCommand(ctx, command, opts)
	if runErr != nil {
		return nil, runErr
	}
	model, path, _, readErr := sbom.ReadFirstBOM([]string{filepath.Join(temp, "bom.json")})
	if readErr != nil {
		return nil, fmt.Errorf("cyclonedx-dotnet did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	return &sbom.Result{
		SBOM:           model,
		Path:           path,
		Tool:           "cyclonedx-dotnet",
		Command:        append([]string{executable}, args...),
		WroteWorkspace: opts.Offline,
	}, nil
}

func dotnetCycloneDXExecutable() (string, []string) {
	if path, err := exec.LookPath("dotnet-CycloneDX"); err == nil {
		return path, nil
	}
	if path, err := exec.LookPath("dotnet"); err == nil {
		return path, []string{"CycloneDX"}
	}
	return "", nil
}

func projectTarget(root string) string {
	if path, _, err := findProject(root); err == nil {
		return path
	}
	for _, pattern := range []string{"*.sln", "*.slnf"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		if len(matches) > 0 {
			sort.Strings(matches)
			return matches[0]
		}
	}
	return root
}
