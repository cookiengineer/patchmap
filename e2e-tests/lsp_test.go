package e2e

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestNewLSPProfiles(t *testing.T) {
	tests := []struct {
		example string
		profile string
	}{
		{example: "cargo", profile: "rust"},
		{example: "nuget", profile: "csharp"},
		{example: "composer", profile: "php"},
		{example: "ruby", profile: "ruby"},
	}
	for _, test := range tests {
		t.Run(test.example, func(t *testing.T) {
			image := manager.build(t, test.example)
			result := manager.run(t, image, "lsp", "profiles")
			if result.ExitCode != 0 {
				t.Fatalf("lsp profiles exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
			}
			found := false
			for _, line := range strings.Split(result.Stdout, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), test.profile+" ") && strings.Contains(line, "available") {
					found = true
				}
			}
			if !found {
				t.Fatalf("profile %s not available:\n%s", test.profile, result.Stdout)
			}
		})
	}
}

func TestLSP(t *testing.T) {
	tests := []struct {
		example   string
		profile   string
		symbol    string
		file      string
		token     string
		pkg       string
		usageFile string
	}{
		{
			example: "safe-upgrade", profile: "go", symbol: "example.com/safe-demo:Version",
			file: "main.go", token: "func Version", pkg: "example.com/safe-demo", usageFile: "main.go",
		},
		{
			example: "java-maven", profile: "java", symbol: "com.example:patchmap-maven-example:App.main(String[])",
			file: "src/main/java/com/example/App.java", token: "static String helper",
			pkg: "com.example:patchmap-maven-example", usageFile: "src/main/java/com/example/App.java",
		},
		{
			example: "java-gradle", profile: "java", symbol: "com.example:patchmap-gradle-example:App.main(String[])",
			file: "src/main/java/com/example/App.java", token: "static String helper",
			pkg: "com.example:patchmap-gradle-example", usageFile: "src/main/java/com/example/App.java",
		},
		{
			example: "npm", profile: "javascript", symbol: "patchmap-npm-example:helper",
			file: "index.js", token: "function helper", pkg: "patchmap-npm-example", usageFile: "index.js",
		},
		{
			example: "python", profile: "python", symbol: "patchmap-python-example:helper",
			file: "app.py", token: "def helper", pkg: "patchmap-python-example", usageFile: "app.py",
		},
	}
	for _, test := range tests {
		t.Run(test.example, func(t *testing.T) {
			image := manager.build(t, test.example)
			profiles := manager.run(t, image, "lsp", "profiles")
			if profiles.ExitCode != 0 {
				t.Fatalf("lsp profiles exit %d\nstdout:\n%s\nstderr:\n%s", profiles.ExitCode, profiles.Stdout, profiles.Stderr)
			}
			profileLine := ""
			for _, line := range strings.Split(profiles.Stdout, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), test.profile+" ") {
					profileLine = line
					break
				}
			}
			if profileLine == "" || !strings.Contains(profileLine, "available") {
				t.Fatalf("profile %s not available:\n%s", test.profile, profiles.Stdout)
			}

			symbols := manager.run(t, image, "lsp", "symbols", "--profile", test.profile, "--format", "text", ".")
			if symbols.ExitCode != 0 {
				t.Fatalf("lsp symbols exit %d\nstdout:\n%s\nstderr:\n%s", symbols.ExitCode, symbols.Stdout, symbols.Stderr)
			}
			if !strings.Contains(symbols.Stdout, test.symbol) {
				t.Fatalf("symbol %s missing:\n%s", test.symbol, symbols.Stdout)
			}

			search := "helper"
			if strings.Contains(test.token, "Version") {
				search = "Version"
			}
			line, column := findPosition(t, filepath.Join(manager.root, "examples", test.example, filepath.FromSlash(test.file)), search)
			references := manager.run(t, image,
				"lsp", "references", "--profile", test.profile,
				"--file", test.file,
				"--line", fmt.Sprint(line),
				"--column", fmt.Sprint(column),
				"--symbol", search,
				"--package", test.pkg,
				"--format", "json",
				".",
			)
			if references.ExitCode != 0 {
				t.Fatalf("lsp references exit %d\nstdout:\n%s\nstderr:\n%s", references.ExitCode, references.Stdout, references.Stderr)
			}
			index := decodeJSON[model.UsageIndex](t, references.Stdout)
			found := false
			for _, usages := range index.Symbols {
				for _, usage := range usages {
					if usage.File == test.usageFile {
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("no reference in %s: %#v", test.usageFile, index.Symbols)
			}
		})
	}
}
