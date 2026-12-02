# patchmap end-to-end tests

This directory contains containerized end-to-end tests for patchmap. The suite
builds the example Containerfiles with Podman and runs `patchmap` inside them.

## Run

```bash
# Full suite (builds all example images)
PATCHMAP_E2E=1 go test ./e2e-tests -v

# A subset
PATCHMAP_E2E=1 go test ./e2e-tests -run 'TestGoLint|TestLSPLintTypeScript' -v
```

Normal `go test ./...` compiles the suite but skips it unless
`PATCHMAP_E2E=1` is set.

If Podman is missing, the suite skips. Set `PATCHMAP_E2E_REQUIRED=1` to fail
instead.

## What is tested

- Go scan output for safe, breaking, and security examples.
- Go lint diagnostics with exact file/line/column and old/new signatures.
- Reachable vulnerability mapping through `lint --security`.
- Maven, Gradle, npm, and Python SBOM acquisition.
- Cargo, NuGet, Composer, and RubyGems manifest SBOM acquisition.
- LSP profile availability and symbol extraction in each language container.
- LSP references mapping back to the example source.
- Non-Go LSP linting with the TypeScript source-pair example.

## Environment

| Variable | Meaning |
| --- | --- |
| `PATCHMAP_E2E=1` | Enable container tests |
| `PATCHMAP_E2E_REQUIRED=1` | Fail instead of skipping when Podman is missing |
| `PATCHMAP_E2E_KEEP_IMAGES=1` | Keep built images after the run |

The tests require network access for the Go module proxy, OSV, Maven Central,
the Gradle Plugin Portal, npm, and PyPI. Images are built from the repository
root so each Containerfile can copy the patchmap source.

Outputs that depend on live advisory or release data are checked structurally.
Pinned lint diagnostics are compared with golden files under
`e2e-tests/testdata/golden`.
