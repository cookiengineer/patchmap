# Scanning with patchmap

This document covers SBOM acquisition, release resolution, API and usage
analysis, LSP profiles, verdicts, and scan-related flags.

## Overview

A scan follows this pipeline:

```text
repository or SBOM
       |
       v
 SBOM acquisition and normalization
       |
       v
 release and candidate selection
       |
       v
 dependency source snapshots
       |
       +-----------------------+
       |                       |
       v                       v
   API diff                usage index
       |                       |
       +-----------+-----------+
                   |
                   v
             OSV + risk engine -> report
```

Go uses native `go/packages`, AST extraction, and the Go module proxy.
Maven, Gradle, npm, and Python use external CycloneDX adapters for SBOM
acquisition. LSP profiles provide symbol and reference inspection for Go, Java,
JavaScript, TypeScript, and Python.

## Quick start

```bash
# Local Go repository
patchmap scan ./examples/safe-upgrade

# Existing SBOM, with an optional repository for usage analysis
patchmap scan --sbom bom.json --repo . .

# Pin one candidate version for deterministic analysis
patchmap scan --to golang.org/x/text@v0.3.1 ./examples/breaking-api

# Only consider versions that fix known vulnerabilities
patchmap scan --security-only ./examples/security-fix

# JSON report
patchmap scan --format json ./examples/breaking-api
```

## SBOM acquisition

### Native Go

`patchmap sbom` creates a CycloneDX 1.7 BOM from:

- `go list -m -json all`
- `go mod graph`
- the main module
- `go.sum` hashes

The main module is placed in `metadata.component`; dependency components use
`pkg:golang/...` purls and `?type=module` BOM references.

```bash
patchmap sbom --format json . > bom.json
patchmap sbom --format xml . > bom.xml
```

### External adapters

The external adapters run official CycloneDX tooling inside the project without
editing manifests or build scripts:

```bash
patchmap sbom --generator maven  ./examples/java-maven
patchmap sbom --generator gradle ./examples/java-gradle
patchmap sbom --generator npm    ./examples/npm
patchmap sbom --generator python ./examples/python
```

Behavior:

- **Maven** invokes a pinned `cyclonedx-maven-plugin` goal directly.
- **Gradle** generates a temporary init script and applies the CycloneDX Gradle plugin.
- **npm** runs `cyclonedx-npm` with `--package-lock-only` and a temporary output file.
- **Python** runs `cyclonedx-py` against requirements, Poetry, Pipenv, or a virtual environment.

Generators write build artifacts where required, but do not modify manifests or
build scripts. External tools and build systems are trusted executables.

### Existing SBOM discovery

```bash
patchmap sbom --locate .
patchmap sbom --locate --format json .
```

The locator searches conventional paths such as:

- `bom.json`, `sbom.json`, `*.cdx.json`
- `target/bom.json`
- `build/reports/cyclonedx/bom.json`
- `build/reports/cyclonedx-direct/bom.json`
- `build/reports/bom.json`

Candidates are validated with `cyclonedx-go`, checked for a main component,
deduplicated by content hash, and marked fresh or stale relative to project
manifests and lockfiles.

## Release and candidate selection

For each supported component, patchmap lists published versions, removes
retracted and pseudo versions, and selects:

- the smallest versions that satisfy known vulnerability fixes;
- the latest patch in the current minor line;
- the latest minor in the current major line;
- the latest overall release;
- explicitly requested `--to` targets.

Prereleases are excluded unless `--include-prerelease` is used. Security-only
mode restricts candidates to releases that satisfy a fixed version.

## API and usage analysis

### Go

Go analysis provides:

- exported function, method, type, field, constant, and variable changes;
- generic type parameters and constraints;
- struct field additions, removals, and type changes;
- interface method changes;
- implementation bodies;
- build-constraint-aware snapshots;
- call sites, field selections, unkeyed literals, and interface implementations.

Usage analysis uses `go/packages` type information from the requiring repository.

### LSP profiles

LSP is used for symbol and reference inspection, not for dependency discovery.

```bash
# Show profiles and whether their servers are available.
patchmap lsp profiles

# Extract exported/visible symbols from a source tree.
patchmap lsp symbols --profile typescript ./examples/npm

# Find references at a declaration position.
patchmap lsp references --profile typescript \
  --file path/to/file.ts --line 12 --column 5 .

# Show hover information.
patchmap lsp hover --profile typescript \
  --file path/to/file.ts --line 12 --column 5 .
```

Profiles:

| Profile | Server |
| --- | --- |
| `go` | `gopls serve` |
| `java` | `jdtls` |
| `javascript` | `typescript-language-server --stdio` |
| `typescript` | `typescript-language-server --stdio` |
| `python` | `pyright-langserver --stdio` |

Go native analysis remains the primary Go path. The `gopls` profile is useful for
parity checks and fallback.

LSP limitations:

- no standardized dependency/import graph;
- hover signatures are server-specific text;
- reference completeness varies by server and workspace;
- Java needs a resolved project classpath;
- JavaScript signatures are weaker than TypeScript.

### Current non-Go scan limitation

Non-Go adapters currently cover SBOM acquisition. Full non-Go `scan` API
diffing still needs candidate dependency source fetching for Maven, npm, and
PyPI. Non-Go linting can already use explicit current/candidate source pairs;
see [LINTING.md](./LINTING.md).

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `compatible` | No breaking used API change and no known caveat |
| `compatible_with_caveats` | Compile-compatible, but behavior, advisory, integrity, or coverage caveats exist |
| `incompatible` | A used breaking API change exists |
| `unknown` | Insufficient data |

Confidence is reported as `high`, `medium`, or `low` based on source availability,
type information, usage coverage, and server capabilities.

## Report formats

`scan --format`:

- `text` — human-readable component and candidate summary;
- `json` — machine-readable `model.Report`;
- `md` — Markdown tables and reasons.

`patchmap diff` uses the same format names for API diffs.

## Flags

### Common flags

| Flag | Meaning |
| --- | --- |
| `--cache-dir` | Cache location |
| `--offline` | Use only cached data |
| `--goos`, `--goarch` | Snapshot platform |
| `--timeout` | Overall command timeout |

### `scan`

| Flag | Meaning |
| --- | --- |
| `--sbom` | Existing CycloneDX file, or `auto` |
| `--repo` | Repository for usage analysis when using `--sbom` |
| `--generator` | SBOM generator: `auto`, `go`, `maven`, `gradle`, `npm`, `python` |
| `--to` | Pin a candidate, as `module@version`; repeatable |
| `--include-tests` | Include test files in usage analysis |
| `--include-prerelease` | Include prerelease candidates |
| `--security-only` | Only vulnerability-fixing candidates |
| `--format` | `text`, `json`, or `md` |
| `--fail-on` | `none`, `breaking`, or `vulnerability` |

### `sbom`

| Flag | Meaning |
| --- | --- |
| `--format` | `json` or `xml` |
| `--output` | Output file, or `-` for stdout |
| `--mode` | Only `mod` is currently supported |
| `--generator` | `auto`, `go`, `maven`, `gradle`, `npm`, `python` |
| `--locate` | Locate existing SBOMs instead of generating |

### `inspect` / `diff`

```bash
patchmap inspect golang.org/x/text@v0.3.0
patchmap diff golang.org/x/text v0.3.0 v0.3.1
```

## Examples

- [safe-upgrade](../examples/safe-upgrade) — compatible addition-only release
- [breaking-api](../examples/breaking-api) — used signature change
- [security-fix](../examples/security-fix) — vulnerability fix
- [security-symbol](../examples/security-symbol) — reachable vulnerable symbol
- [java-maven](../examples/java-maven), [java-gradle](../examples/java-gradle),
  [npm](../examples/npm), [python](../examples/python) — SBOM adapters

Example containers include the matching LSP server:

```bash
podman run --rm patchmap-safe-upgrade lsp profiles
podman run --rm patchmap-java-maven lsp symbols --profile java .
podman run --rm patchmap-npm lsp symbols --profile javascript .
podman run --rm patchmap-python lsp symbols --profile python .
```
