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
Cargo, NuGet, Composer, and RubyGems have native manifest SBOM generators and
optional official CycloneDX adapters. Maven, Gradle, npm, and Python use
external CycloneDX adapters for SBOM acquisition. LSP profiles provide symbol
and reference inspection for Go, Java, JavaScript, TypeScript, Python, Rust, C#,
PHP, and Ruby.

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

# Native manifest adapters (read-only, no toolchain execution)
patchmap sbom --generator cargo    ./examples/cargo
patchmap sbom --generator nuget    ./examples/nuget
patchmap sbom --generator composer ./examples/composer
patchmap sbom --generator gem      ./examples/ruby

# Official CycloneDX tool adapters
patchmap sbom --generator cyclonedx-cargo    ./examples/cargo
patchmap sbom --generator cyclonedx-dotnet   ./examples/nuget
patchmap sbom --generator cyclonedx-composer ./examples/composer
patchmap sbom --generator cyclonedx-ruby     ./examples/ruby
```

Behavior:

- **Maven** invokes a pinned `cyclonedx-maven-plugin` goal directly.
- **Gradle** generates a temporary init script and applies the CycloneDX Gradle plugin.
- **npm** runs `cyclonedx-npm` with `--package-lock-only` and a temporary output file.
- **Python** runs `cyclonedx-py` against requirements, Poetry, Pipenv, or a virtual environment.
- **Cargo** parses `Cargo.toml` and `Cargo.lock` without executing Cargo.
- **NuGet** parses `packages.lock.json` and project files without executing `dotnet`.
- **Composer** parses `composer.json` and `composer.lock` without executing Composer.
- **RubyGems** parses `Gemfile.lock` and gemspec metadata without executing Bundler.
- **`cyclonedx-cargo`** runs `cargo-cyclonedx`; it writes a temporary BOM next
  to `Cargo.toml`, which patchmap removes after reading.
- **`cyclonedx-dotnet`** runs the `dotnet-CycloneDX` global tool.
- **`cyclonedx-composer`** runs the `CycloneDX:make-sbom` Composer plugin.
- **`cyclonedx-ruby`** runs the `cyclonedx-ruby` gem.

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

For each supported component, patchmap lists published versions using the
ecosystem's native version ordering, removes retracted and pseudo versions, and
selects:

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

| Profile | Server | Ecosystem |
| --- | --- | --- |
| `go` | `gopls serve` | Go |
| `java` | `jdtls` | Java |
| `javascript` | `typescript-language-server --stdio` | npm |
| `typescript` | `typescript-language-server --stdio` | npm |
| `python` | `pyright-langserver --stdio` | PyPI |
| `rust` | `rust-analyzer` | Cargo |
| `csharp` | `csharp-ls` | NuGet |
| `php` | `intelephense --stdio` | Composer |
| `ruby` | `ruby-lsp` | RubyGems |

Aliases are accepted: `cargo` → `rust`, `dotnet`/`nuget` → `csharp`,
`composer` → `php`, and `gem`/`rubygems` → `ruby`.

Go native analysis remains the primary Go path. The `gopls` profile is useful for
parity checks and fallback.

LSP limitations:

- no standardized dependency/import graph;
- hover signatures are server-specific text;
- reference completeness varies by server and workspace;
- Java needs a resolved project classpath;
- C# requires a restored project/classpath;
- PHP and Ruby visibility heuristics are less precise than compiled languages;
- JavaScript signatures are weaker than TypeScript.

### Non-Go scan coverage

Cargo, Composer, and RubyGems have release listing, source fetching, and
LSP-backed API diffing. `scan` fetches the current dependency source, extracts
symbols, then uses the language server to map changed declarations to
repository references.

- Cargo uses crates.io and `.crate` archives.
- Composer uses Packagist and distribution zip archives.
- RubyGems uses the RubyGems API and `.gem` archives.
- NuGet supports SBOM, release, and vulnerability data, but not assembly API
  diffing because `.nupkg` packages normally contain compiled binaries.

Non-Go linting can also use explicit current/candidate source pairs; see
[LINTING.md](./LINTING.md).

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
| `--generator` | SBOM generator: `auto`, `go`, `maven`, `gradle`, `npm`, `python`, `cargo`, `nuget`, `composer`, `gem`, `cyclonedx-cargo`, `cyclonedx-dotnet`, `cyclonedx-composer`, `cyclonedx-ruby` |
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
| `--generator` | `auto`, `go`, `maven`, `gradle`, `npm`, `python`, `cargo`, `nuget`, `composer`, `gem`, or a `cyclonedx-*` adapter |
| `--locate` | Locate existing SBOMs instead of generating |

### `inspect` / `diff`

```bash
patchmap inspect golang.org/x/text@v0.3.0
patchmap diff golang.org/x/text v0.3.0 v0.3.1

patchmap inspect --ecosystem cargo serde@1.0.200
patchmap diff --ecosystem composer monolog/monolog 3.6.0 3.7.0
patchmap diff --ecosystem gem rack 3.0.0 3.0.1
```

`--ecosystem` defaults to `go`. NuGet `inspect`/`diff` are not available because
NuGet packages normally contain compiled assemblies.

## Examples

- [safe-upgrade](../examples/safe-upgrade) — compatible addition-only release
- [breaking-api](../examples/breaking-api) — used signature change
- [security-fix](../examples/security-fix) — vulnerability fix
- [security-symbol](../examples/security-symbol) — reachable vulnerable symbol
- [java-maven](../examples/java-maven), [java-gradle](../examples/java-gradle),
  [npm](../examples/npm), [python](../examples/python),
  [cargo](../examples/cargo), [nuget](../examples/nuget),
  [composer](../examples/composer), [ruby](../examples/ruby) — SBOM adapters

Example containers include the matching LSP server:

```bash
podman run --rm patchmap-safe-upgrade lsp profiles
podman run --rm patchmap-java-maven lsp symbols --profile java .
podman run --rm patchmap-npm lsp symbols --profile javascript .
podman run --rm patchmap-python lsp symbols --profile python .
podman run --rm patchmap-cargo lsp symbols --profile rust .
podman run --rm patchmap-nuget lsp symbols --profile csharp .
podman run --rm patchmap-composer lsp symbols --profile php .
podman run --rm patchmap-ruby lsp symbols --profile ruby .
```
