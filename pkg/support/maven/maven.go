// Package maven generates CycloneDX SBOMs for Maven projects without modifying them.
package maven

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// PluginVersion is the pinned CycloneDX Maven plugin version.
const PluginVersion = "2.9.3"

// Adapter implements sbom.Generator for Maven.
type Adapter struct {
	PluginVersion string
}

// New creates a Maven adapter.
func New() *Adapter {
	return &Adapter{PluginVersion: PluginVersion}
}

// Name implements sbom.Generator.
func (a *Adapter) Name() string { return "maven" }

// Detect implements sbom.Generator.
func (a *Adapter) Detect(_ context.Context, root string) (bool, error) {
	info, err := os.Stat(filepath.Join(root, "pom.xml"))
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
	temp, err := sbom.TempDir(opts, "maven")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)

	outputName := "patchmap-bom"
	outputDir := temp
	executable := mavenExecutable(root)
	version := a.PluginVersion
	if version == "" {
		version = PluginVersion
	}
	args := []string{"-B", "-ntp"}
	if opts.Offline {
		args = append(args, "-o")
	}
	args = append(args,
		"org.cyclonedx:cyclonedx-maven-plugin:"+version+":makeAggregateBom",
		"-DoutputFormat=json",
		"-DoutputName="+outputName,
		"-DoutputDirectory="+outputDir,
		"-Dcyclonedx.skipAttach=true",
	)
	args = append(args, opts.ExtraArgs...)

	command := sbom.Command{
		Name:       "maven",
		Executable: executable,
		Args:       args,
		Dir:        root,
	}
	output, runErr := sbom.RunCommand(ctx, command, opts)
	if runErr != nil {
		return nil, runErr
	}

	expected := filepath.Join(outputDir, outputName+".json")
	paths := []string{expected}
	paths = append(paths, findJSONFiles(outputDir)...)
	paths = append(paths,
		filepath.Join(root, "target", "bom.json"),
		filepath.Join(root, "target", "patchmap-bom.json"),
	)
	model, path, _, readErr := sbom.ReadFirstBOM(paths)
	if readErr != nil {
		return nil, fmt.Errorf("maven did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	result := &sbom.Result{
		SBOM:    model,
		Path:    path,
		Tool:    "cyclonedx-maven-plugin",
		Command: append([]string{executable}, args...),
	}
	if path != expected {
		result.Warnings = append(result.Warnings, "used fallback Maven SBOM path "+path)
	}
	return result, nil
}

func mavenExecutable(root string) string {
	for _, name := range []string{"mvnw", "mvnw.cmd"} {
		path := filepath.Join(root, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return "mvn"
}

func findJSONFiles(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	paths := make([]string, 0)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			paths = append(paths, filepath.Join(root, entry.Name()))
		}
	}
	return paths
}
