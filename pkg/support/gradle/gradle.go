// Package gradle generates CycloneDX SBOMs for Gradle projects without editing their build files.
package gradle

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

// PluginVersion is the pinned CycloneDX Gradle plugin version.
const PluginVersion = "3.6.1"

// Adapter implements sbom.Generator for Gradle.
type Adapter struct {
	PluginVersion string
}

// New creates a Gradle adapter.
func New() *Adapter {
	return &Adapter{PluginVersion: PluginVersion}
}

// Name implements sbom.Generator.
func (a *Adapter) Name() string { return "gradle" }

// Detect implements sbom.Generator.
func (a *Adapter) Detect(_ context.Context, root string) (bool, error) {
	for _, name := range []string{"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"} {
		if info, err := os.Stat(filepath.Join(root, name)); err == nil && !info.IsDir() {
			return true, nil
		}
	}
	return false, nil
}

// Generate implements sbom.Generator.
func (a *Adapter) Generate(ctx context.Context, root string, opts sbom.Options) (*sbom.Result, error) {
	temp, err := sbom.TempDir(opts, "gradle")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temp)

	version := a.PluginVersion
	if version == "" {
		version = PluginVersion
	}
	initScript := filepath.Join(temp, "patchmap-cyclonedx.gradle")
	script := fmt.Sprintf(`import org.cyclonedx.gradle.CyclonedxPlugin

initscript {
    repositories {
        gradlePluginPortal()
    }
    dependencies {
        classpath 'org.cyclonedx.bom:org.cyclonedx.bom.gradle.plugin:%s'
    }
}

rootProject {
    apply plugin: CyclonedxPlugin
}
`, version)
	if err := sbom.WriteFile(initScript, []byte(script)); err != nil {
		return nil, err
	}

	executable := gradleExecutable(root)
	args := []string{"cyclonedxBom", "--init-script", initScript, "--no-daemon", "--console=plain"}
	if opts.Offline {
		args = append(args, "--offline")
	}
	args = append(args, opts.ExtraArgs...)
	command := sbom.Command{
		Name:       "gradle",
		Executable: executable,
		Args:       args,
		Dir:        root,
	}
	output, runErr := sbom.RunCommand(ctx, command, opts)
	if runErr != nil {
		return nil, runErr
	}

	paths := []string{
		filepath.Join(root, "build", "reports", "cyclonedx", "bom.json"),
		filepath.Join(root, "build", "reports", "cyclonedx-direct", "bom.json"),
		filepath.Join(root, "build", "reports", "bom.json"),
		filepath.Join(root, "build", "reports", "cyclonedx", "bom.xml"),
	}
	model, path, _, readErr := sbom.ReadFirstBOM(paths)
	if readErr != nil {
		return nil, fmt.Errorf("gradle did not produce a readable SBOM: %w (stdout: %s)", readErr, strings.TrimSpace(output.Stdout))
	}
	result := &sbom.Result{
		SBOM:           model,
		Path:           path,
		Tool:           "cyclonedx-gradle-plugin",
		Command:        append([]string{executable}, args...),
		WroteWorkspace: true,
	}
	if strings.Contains(path, "cyclonedx-direct") {
		result.Warnings = append(result.Warnings, "only a direct Gradle SBOM was found; aggregate SBOM may be missing")
	}
	return result, nil
}

func gradleExecutable(root string) string {
	for _, name := range []string{"gradlew", "gradlew.bat"} {
		path := filepath.Join(root, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return "gradle"
}
