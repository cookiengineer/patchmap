package e2e

import (
	"strings"
	"testing"
)

func TestLSPLintTypeScript(t *testing.T) {
	image := manager.build(t, "lsp-typescript")

	breaking := manager.run(t, image)
	if breaking.ExitCode != 1 {
		t.Fatalf("breaking lint exit %d\nstdout:\n%s\nstderr:\n%s", breaking.ExitCode, breaking.Stdout, breaking.Stderr)
	}
	if !strings.Contains(breaking.Stdout, "src/main.ts:3:13") ||
		!strings.Contains(breaking.Stdout, "breaking-signature") ||
		!strings.Contains(breaking.Stdout, "greet") {
		t.Fatalf("unexpected breaking lint output:\n%s", breaking.Stdout)
	}
	if !strings.Contains(breaking.Stdout, "name: string") ||
		!strings.Contains(breaking.Stdout, "punctuation: string") {
		t.Fatalf("missing old/new signatures:\n%s", breaking.Stdout)
	}

	safe := manager.run(t, image,
		"lint", "--profile", "typescript",
		"--module", "example-lib",
		"--from-source", "vendor/lib",
		"--to-source", ".candidate-safe/lib",
		".",
	)
	if safe.ExitCode != 0 {
		t.Fatalf("safe lint exit %d\nstdout:\n%s\nstderr:\n%s", safe.ExitCode, safe.Stdout, safe.Stderr)
	}
	if strings.TrimSpace(safe.Stdout) != "" {
		t.Fatalf("expected no safe diagnostics:\n%s", safe.Stdout)
	}
}
