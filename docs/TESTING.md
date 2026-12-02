# Testing patchmap

This document covers unit tests, race tests, static checks, and the containerized
end-to-end suite.

## Unit tests

```bash
CGO_ENABLED=0 go test ./...
```

Key packages:

| Package | Coverage |
| --- | --- |
| `internal/cdx` | CycloneDX conversion, purl handling |
| `internal/cache` | atomic cache writes and path safety |
| `internal/registry/goproxy` | module proxy protocol and caching |
| `internal/golang` / `support/golang` | SBOM, AST snapshots, source fetching |
| `internal/diff` | API diff classification |
| `internal/usage` | `go/packages` usage indexing |
| `internal/intel/osv` | OSV queries, ranges, alias dedupe |
| `internal/risk` | verdict and confidence rules |
| `internal/lint` | diagnostics and LSP source-pair linting |
| `pkg/support/lsp` | JSON-RPC client, profiles, symbol/reference provider |
| `pkg/support/maven` / `gradle` / `npm` / `python` | adapter behavior with fake tools |
| `pkg/support/cargo` / `nuget` / `composer` / `ruby` | manifest parsing, purls, release/source metadata |
| `pkg/support/sbom` | command runner, locator, archive extraction, output validation |

## Race tests

```bash
go test -race ./...
```

Race tests require CGO. They are separate from the CGO-disabled release build.

## Static checks and build

```bash
go vet ./...
CGO_ENABLED=0 go build -trimpath ./cmd/patchmap
```

The release build is a statically linked, CGO-free binary.

## End-to-end tests

The E2E suite lives in `e2e-tests/` and uses Podman to build and run the example
Containerfiles.

```bash
PATCHMAP_E2E=1 go test ./e2e-tests -v
```

Normal `go test ./...` compiles the E2E package but skips container execution
unless `PATCHMAP_E2E=1` is set.

### Prerequisites

- Podman
- Network access for Go modules, OSV, Maven Central, Gradle Plugin Portal, npm,
  PyPI, crates.io, NuGet, Packagist, and RubyGems
- Enough disk space for the language toolchains and images

If Podman is missing, the suite skips. Set `PATCHMAP_E2E_REQUIRED=1` to fail
instead.

### Environment

| Variable | Meaning |
| --- | --- |
| `PATCHMAP_E2E=1` | Enable container tests |
| `PATCHMAP_E2E_REQUIRED=1` | Fail instead of skipping without Podman |
| `PATCHMAP_E2E_KEEP_IMAGES=1` | Keep built images after the run |

### What is covered

- **Go scan**
  - safe upgrade verdict
  - pinned breaking upgrade verdict
  - reachable vulnerability locations
- **Go lint**
  - exact file/line/column
  - old/new signatures
  - golden diagnostic output
  - vulnerability diagnostics via `--security`
- **SBOM acquisition**
  - Maven, Gradle, npm, and Python external adapters
  - Cargo, NuGet, Composer, and RubyGems native manifest adapters
  - Cargo, .NET, Composer, and Ruby CycloneDX tools where installed
- **LSP**
  - profile availability, including Rust, C#, PHP, and Ruby
  - symbol extraction
  - reference mapping back to example source
  - TypeScript source-pair non-Go linting

Test files:

| File | Purpose |
| --- | --- |
| `e2e-tests/harness_test.go` | Podman build/run harness and cleanup |
| `e2e-tests/go_test.go` | Go scan and lint scenarios |
| `e2e-tests/external_test.go` | Maven/Gradle/npm/Python SBOM acquisition |
| `e2e-tests/lsp_test.go` | LSP profiles, symbols, references |
| `e2e-tests/lsp_lint_test.go` | Non-Go source-pair LSP linting |

### Determinism

Live inputs such as OSV advisories and latest releases change over time. The suite
therefore uses:

- pinned `--to` targets for lint diagnostics;
- golden files for deterministic lint output;
- structural assertions for scan reports;
- selected component/symbol assertions for SBOM and LSP output.

Golden files live under `e2e-tests/testdata/golden/`.

### Debugging

Podman build/run failures include captured stdout/stderr. To keep images after a
run:

```bash
PATCHMAP_E2E_KEEP_IMAGES=1 PATCHMAP_E2E=1 go test ./e2e-tests -v
```

Run a single scenario:

```bash
PATCHMAP_E2E=1 go test ./e2e-tests -run 'TestGoLint|TestLSPLintTypeScript' -v
```

## Manual container checks

```bash
podman build -f examples/safe-upgrade/Containerfile -t patchmap-safe-upgrade .
podman run --rm patchmap-safe-upgrade

podman build -f examples/java-maven/Containerfile -t patchmap-java-maven .
podman run --rm patchmap-java-maven lsp symbols --profile java .

podman build -f examples/lsp-typescript/Containerfile -t patchmap-lsp-typescript .
podman run --rm patchmap-lsp-typescript
```

See [../e2e-tests/README.md](../e2e-tests/README.md) for the full E2E guide.
