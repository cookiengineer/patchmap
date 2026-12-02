package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"

	"github.com/cookiengineer/patchmap/internal/cdx"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support/lsp"
	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func buildModuleZip(t *testing.T, modulePath, version string, files map[string]string) []byte {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		writeTestFile(t, filepath.Join(dir, filepath.FromSlash(name)), content)
	}
	var buffer bytes.Buffer
	if err := modzip.CreateFromDir(&buffer, module.Version{Path: modulePath, Version: version}, dir); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func startFakeProxy(t *testing.T, zips map[string][]byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/example.com/dep/@v/list":
			_, _ = writer.Write([]byte("v1.0.0\nv1.1.0\n"))
		case "/example.com/dep/@v/v1.0.0.mod", "/example.com/dep/@v/v1.1.0.mod":
			_, _ = writer.Write([]byte("module example.com/dep\n\ngo 1.27.1\n"))
		case "/example.com/dep/@v/v1.0.0.zip":
			_, _ = writer.Write(zips["v1.0.0"])
		case "/example.com/dep/@v/v1.1.0.zip":
			_, _ = writer.Write(zips["v1.1.0"])
		default:
			http.NotFound(writer, request)
		}
	}))
}

func startFakeOSV(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/query" {
			http.NotFound(writer, request)
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"vulns": []map[string]any{{
				"id":      "GO-TEST-1",
				"summary": "test vulnerability",
				"aliases": []string{"CVE-2026-0001"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "example.com/dep", "ecosystem": "Go"},
					"ranges": []map[string]any{{
						"type":   "SEMVER",
						"events": []map[string]string{{"introduced": "0"}, {"fixed": "1.1.0"}},
					}},
					"ecosystem_specific": map[string]any{
						"imports": []map[string]any{{
							"path":    "example.com/dep/pkg",
							"symbols": []string{"Used"},
						}},
					},
				}},
			}},
		})
	}))
}

func setupE2ERepo(t *testing.T) (appDir string, zips map[string][]byte) {
	t.Helper()
	root := t.TempDir()
	depDir := filepath.Join(root, "dep")
	appDir = filepath.Join(root, "app")

	v1Files := map[string]string{
		"go.mod": "module example.com/dep\n\ngo 1.27.1\n",
		"pkg/pkg.go": `package pkg

type Config struct {
	Name string
}

func Used() string { return "v1" }

func Unused() {}

func (c Config) Method() string { return c.Name }
`,
	}
	v2Files := map[string]string{
		"go.mod": "module example.com/dep\n\ngo 1.27.1\n",
		"pkg/pkg.go": `package pkg

type Config struct {
	Name  string
	Added string
}

func Used() string { return "v1.1" }

func (c Config) Method() string { return c.Name }
`,
	}
	zips = map[string][]byte{
		"v1.0.0": buildModuleZip(t, "example.com/dep", "v1.0.0", v1Files),
		"v1.1.0": buildModuleZip(t, "example.com/dep", "v1.1.0", v2Files),
	}

	for name, content := range v1Files {
		writeTestFile(t, filepath.Join(depDir, filepath.FromSlash(name)), content)
	}
	writeTestFile(t, filepath.Join(appDir, "go.mod"), `module example.com/app

go 1.27.1

require example.com/dep v1.0.0

replace example.com/dep => ../dep
`)
	writeTestFile(t, filepath.Join(appDir, "main.go"), `package main

import "example.com/dep/pkg"

func main() {
	_ = pkg.Used()
	c := pkg.Config{Name: "hello"}
	_ = c.Method()
}
`)
	return appDir, zips
}

func TestRunScanAndDiffEndToEnd(t *testing.T) {
	appDir, zips := setupE2ERepo(t)
	proxy := startFakeProxy(t, zips)
	defer proxy.Close()
	osvServer := startFakeOSV(t)
	defer osvServer.Close()
	t.Setenv("GOPROXY", proxy.URL)
	t.Setenv("PATCHMAP_OSV_URL", osvServer.URL)
	cacheDir := t.TempDir()

	var stdout, stderr bytes.Buffer
	code := Run([]string{"scan", "--cache-dir", cacheDir, "--format", "json", appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exit %d, stderr: %s", code, stderr.String())
	}
	var report model.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, stdout.String())
	}
	if len(report.Findings) == 0 || report.Findings[0].Reachability != model.ReachabilityUsed {
		t.Fatalf("expected reachable finding, got %#v", report.Findings)
	}
	if len(report.Components) != 1 {
		t.Fatalf("expected one component, got %#v", report.Components)
	}
	recommendations := report.Components[0].Recommendations
	if len(recommendations) == 0 {
		t.Fatalf("expected recommendations, report: %s", stdout.String())
	}
	candidate := recommendations[len(recommendations)-1]
	if candidate.Candidate.Version != "v1.1.0" {
		t.Fatalf("unexpected candidate: %#v", candidate)
	}
	if candidate.Verdict != model.VerdictCompatibleWithCaveat {
		t.Fatalf("expected caveat verdict, got %s", candidate.Verdict)
	}
	if len(candidate.Fixed) != 1 || candidate.Fixed[0].ID != "GO-TEST-1" {
		t.Fatalf("expected fixed vulnerability, got %#v", candidate.Fixed)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"diff", "--cache-dir", cacheDir, "example.com/dep", "v1.0.0", "v1.1.0"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("diff exit %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "example.com/dep/pkg") {
		t.Fatalf("diff output missing package: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"inspect", "--cache-dir", cacheDir, "example.com/dep@v1.0.0"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("inspect exit %d, stderr: %s", code, stderr.String())
	}
	var snapshot model.Snapshot
	if err := json.Unmarshal(stdout.Bytes(), &snapshot); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(snapshot.Packages) == 0 {
		t.Fatal("inspect returned no packages")
	}
}

func TestRunMarkdownReport(t *testing.T) {
	appDir, zips := setupE2ERepo(t)
	proxy := startFakeProxy(t, zips)
	defer proxy.Close()
	osvServer := startFakeOSV(t)
	defer osvServer.Close()
	t.Setenv("GOPROXY", proxy.URL)
	t.Setenv("PATCHMAP_OSV_URL", osvServer.URL)

	var stdout, stderr bytes.Buffer
	code := Run([]string{"scan", "--cache-dir", t.TempDir(), "--format", "md", appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exit %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "# patchmap report") || !strings.Contains(stdout.String(), "GO-TEST-1") {
		t.Fatalf("unexpected markdown report: %s", stdout.String())
	}
}

func TestRunScanPolicyViolation(t *testing.T) {
	appDir, zips := setupE2ERepo(t)
	proxy := startFakeProxy(t, zips)
	defer proxy.Close()
	osvServer := startFakeOSV(t)
	defer osvServer.Close()
	t.Setenv("GOPROXY", proxy.URL)
	t.Setenv("PATCHMAP_OSV_URL", osvServer.URL)

	var stdout, stderr bytes.Buffer
	code := Run([]string{"scan", "--cache-dir", t.TempDir(), "--fail-on", "vulnerability", appDir}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected policy exit 1, got %d\n%s", code, stderr.String())
	}
}

func TestRunSBOM(t *testing.T) {
	appDir, _ := setupE2ERepo(t)
	var stdout, stderr bytes.Buffer
	code := Run([]string{"sbom", "--cache-dir", t.TempDir(), "--format", "json", appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sbom exit %d, stderr: %s", code, stderr.String())
	}
	sbom, err := cdx.Decode(bytes.NewReader(stdout.Bytes()), cdx.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	if sbom.Main == nil || sbom.Main.Module != "example.com/app" {
		t.Fatalf("unexpected main: %#v", sbom.Main)
	}
	if len(sbom.Components) != 1 || sbom.Components[0].Module != "example.com/dep" {
		t.Fatalf("unexpected components: %#v", sbom.Components)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"sbom", "--cache-dir", t.TempDir(), "--format", "xml", appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("xml sbom exit %d, stderr: %s", code, stderr.String())
	}
	xmlSBOM, err := cdx.Decode(bytes.NewReader(stdout.Bytes()), cdx.FormatXML)
	if err != nil {
		t.Fatal(err)
	}
	if xmlSBOM.Main == nil || xmlSBOM.Main.Module != "example.com/app" {
		t.Fatalf("unexpected XML main: %#v", xmlSBOM.Main)
	}
}

func TestRunScanFromSBOM(t *testing.T) {
	appDir, zips := setupE2ERepo(t)
	proxy := startFakeProxy(t, zips)
	defer proxy.Close()
	osvServer := startFakeOSV(t)
	defer osvServer.Close()
	t.Setenv("GOPROXY", proxy.URL)
	t.Setenv("PATCHMAP_OSV_URL", osvServer.URL)
	cacheDir := t.TempDir()
	sbomPath := filepath.Join(t.TempDir(), "bom.json")

	var stdout, stderr bytes.Buffer
	code := Run([]string{"sbom", "--cache-dir", cacheDir, "--output", sbomPath, appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sbom exit %d, stderr: %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"scan", "--cache-dir", cacheDir, "--sbom", sbomPath, "--repo", appDir, "--format", "json", appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan from sbom exit %d, stderr: %s", code, stderr.String())
	}
	var report model.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Components) != 1 || len(report.Components[0].Recommendations) == 0 {
		t.Fatalf("unexpected report: %#v", report.Components)
	}
}

func TestRunDoctor(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"doctor", "--cache-dir", t.TempDir()}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("doctor exit %d, stderr: %s", code, stderr.String())
	}
	for _, expected := range []string{"patchmap:", "cache:", "goproxy:", "osv:"} {
		if !strings.Contains(stdout.String(), expected) {
			t.Fatalf("doctor output missing %q: %s", expected, stdout.String())
		}
	}
}

func TestRunSBOMLocate(t *testing.T) {
	appDir, _ := setupE2ERepo(t)
	sbomPath := filepath.Join(appDir, "bom.json")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"sbom", "--cache-dir", t.TempDir(), "--output", sbomPath, appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sbom exit %d, stderr: %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"sbom", "--locate", "--format", "json", appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("locate exit %d, stderr: %s", code, stderr.String())
	}
	var candidates []sbom.Candidate
	if err := json.Unmarshal(stdout.Bytes(), &candidates); err != nil {
		t.Fatal(err)
	}
	if len(candidates) == 0 {
		t.Fatalf("no SBOM candidates found: %s", stdout.String())
	}
	if candidates[0].Path != sbomPath {
		t.Fatalf("unexpected candidate path %q, want %q", candidates[0].Path, sbomPath)
	}
}

func TestRunSBOMWithMavenAdapter(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte("<project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "fixture.json")
	fixtureBOM := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "bom-ref": "pkg:maven/example/fixture@1.0.0",
      "name": "example/fixture",
      "version": "1.0.0",
      "purl": "pkg:maven/example/fixture@1.0.0"
    }
  },
  "components": []
}`
	if err := os.WriteFile(fixture, []byte(fixtureBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(root, "mvnw")
	script := `#!/bin/sh
out=""
name=""
for arg in "$@"; do
  case "$arg" in
    -DoutputDirectory=*) out="${arg#-DoutputDirectory=}" ;;
    -DoutputName=*) name="${arg#-DoutputName=}" ;;
  esac
done
mkdir -p "$out"
cp "$FIXTURE" "$out/$name.json"
`
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIXTURE", fixture)

	var stdout, stderr bytes.Buffer
	code := Run([]string{"sbom", "--cache-dir", t.TempDir(), "--generator", "auto", root}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sbom exit %d, stderr: %s", code, stderr.String())
	}
	sbom, err := cdx.Decode(bytes.NewReader(stdout.Bytes()), cdx.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	if sbom.Main == nil || sbom.Main.Module != "example:fixture" {
		t.Fatalf("unexpected main component: %#v", sbom.Main)
	}
}

func TestRunLSPProfiles(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"lsp", "profiles", "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("lsp profiles exit %d, stderr: %s", code, stderr.String())
	}
	var profiles []lsp.Profile
	if err := json.Unmarshal(stdout.Bytes(), &profiles); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, profile := range profiles {
		found[profile.Name] = true
	}
	for _, expected := range []string{"go", "java", "javascript", "typescript", "python"} {
		if !found[expected] {
			t.Fatalf("missing LSP profile %s: %#v", expected, found)
		}
	}
}

func setupE2EBreakingRepo(t *testing.T) (appDir string, zips map[string][]byte) {
	t.Helper()
	root := t.TempDir()
	depDir := filepath.Join(root, "dep")
	appDir = filepath.Join(root, "app")
	v1Files := map[string]string{
		"go.mod": "module example.com/dep\n\ngo 1.27.1\n",
		"pkg/pkg.go": `package pkg

func Used(value int) string { return "v1" }
`,
	}
	v2Files := map[string]string{
		"go.mod": "module example.com/dep\n\ngo 1.27.1\n",
		"pkg/pkg.go": `package pkg

func Used(value string) string { return "v2" }
`,
	}
	zips = map[string][]byte{
		"v1.0.0": buildModuleZip(t, "example.com/dep", "v1.0.0", v1Files),
		"v1.1.0": buildModuleZip(t, "example.com/dep", "v1.1.0", v2Files),
	}
	for name, content := range v1Files {
		writeTestFile(t, filepath.Join(depDir, filepath.FromSlash(name)), content)
	}
	writeTestFile(t, filepath.Join(appDir, "go.mod"), `module example.com/app

go 1.27.1

require example.com/dep v1.0.0

replace example.com/dep => ../dep
`)
	writeTestFile(t, filepath.Join(appDir, "main.go"), `package main

import "example.com/dep/pkg"

func main() {
	_ = pkg.Used(1)
}
`)
	return appDir, zips
}

func TestRunLintBreakingGo(t *testing.T) {
	appDir, zips := setupE2EBreakingRepo(t)
	proxy := startFakeProxy(t, zips)
	defer proxy.Close()
	osvServer := startFakeOSV(t)
	defer osvServer.Close()
	t.Setenv("GOPROXY", proxy.URL)
	t.Setenv("PATCHMAP_OSV_URL", osvServer.URL)

	var stdout, stderr bytes.Buffer
	code := Run([]string{"lint", "--cache-dir", t.TempDir(), "--to", "example.com/dep@v1.1.0", appDir}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("lint exit %d, stdout: %s, stderr: %s", code, stdout.String(), stderr.String())
	}
	output := stdout.String()
	if !strings.Contains(output, "main.go:6") || !strings.Contains(output, "breaking-signature") {
		t.Fatalf("missing breaking diagnostic: %s", output)
	}
	if !strings.Contains(output, "func(value int) string") || !strings.Contains(output, "func(value string) string") {
		t.Fatalf("missing old/new signatures: %s", output)
	}
}

func TestRunLintSafeGo(t *testing.T) {
	appDir, zips := setupE2ERepo(t)
	proxy := startFakeProxy(t, zips)
	defer proxy.Close()
	osvServer := startFakeOSV(t)
	defer osvServer.Close()
	t.Setenv("GOPROXY", proxy.URL)
	t.Setenv("PATCHMAP_OSV_URL", osvServer.URL)

	var stdout, stderr bytes.Buffer
	code := Run([]string{"lint", "--cache-dir", t.TempDir(), "--to", "example.com/dep@v1.1.0", appDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("lint exit %d, stdout: %s, stderr: %s", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "error [") {
		t.Fatalf("unexpected error diagnostic: %s", stdout.String())
	}
}

func TestRunLintSecurity(t *testing.T) {
	appDir, zips := setupE2ERepo(t)
	proxy := startFakeProxy(t, zips)
	defer proxy.Close()
	osvServer := startFakeOSV(t)
	defer osvServer.Close()
	t.Setenv("GOPROXY", proxy.URL)
	t.Setenv("PATCHMAP_OSV_URL", osvServer.URL)

	var stdout, stderr bytes.Buffer
	code := Run([]string{"lint", "--cache-dir", t.TempDir(), "--security", "--to", "example.com/dep@v1.1.0", appDir}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("lint exit %d, stdout: %s, stderr: %s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "vulnerability-reachable") || !strings.Contains(stdout.String(), "GO-TEST-1") {
		t.Fatalf("missing vulnerability diagnostic: %s", stdout.String())
	}
}
