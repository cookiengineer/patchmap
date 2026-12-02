# patchmap

Patchmap analyses dependencies for compatibility and security, and maps breaking
changes and vulnerabilities back to the source code that uses them.

It combines CycloneDX SBOMs, package release metadata, OSV advisories, API diffs,
and language semantic analysis to answer:

- Is this upgrade compatible with the code that actually uses the dependency?
- Which specific call sites must be changed to be able to upgrade?
- Which vulnerabilities are reachable, and which releases fix them?

## Language support

| Language                      | Adapter                            | Example                                 |
|-------------------------------|------------------------------------|-----------------------------------------|
| Go                            | [golang](./pkg/support/golang)     | [safe-upgrade](./examples/safe-upgrade) |
| Java (Maven)                  | [maven](./pkg/support/maven)       | [java-maven](./examples/java-maven)     |
| Java (Gradle)                 | [gradle](./pkg/support/gradle)     | [java-gradle](./examples/java-gradle)   |
| JavaScript / TypeScript (npm) | [npm](./pkg/support/npm)           | [npm](./examples/npm)                   |
| Python                        | [python](./pkg/support/python)     | [python](./examples/python)             |
| Rust (Cargo)                  | [cargo](./pkg/support/cargo)       | [cargo](./examples/cargo)               |
| .NET (NuGet)                  | [nuget](./pkg/support/nuget)       | [nuget](./examples/nuget)               |
| PHP (Composer)                | [composer](./pkg/support/composer) | [composer](./examples/composer)         |
| Ruby (RubyGems)               | [ruby](./pkg/support/ruby)         | [ruby](./examples/ruby)                 |

Current state:

- Go has native SBOM generation, release resolution, API snapshots, usage
  analysis, vulnerability mapping, and linting.
- Cargo, Composer, and RubyGems have native manifest SBOM generation, release
  resolution, source fetching, LSP-backed API snapshots, usage analysis, and
  candidate `scan`/`diff` support.
- Maven, Gradle, npm, Python, and NuGet have SBOM acquisition adapters. NuGet
  scans report vulnerability and release data but do not yet diff compiled
  assemblies.
- Every ecosystem has a read-only manifest generator. Cargo, NuGet, Composer,
  and RubyGems additionally have official CycloneDX tool adapters
  (`cyclonedx-cargo`, `cyclonedx-dotnet`, `cyclonedx-composer`,
  `cyclonedx-ruby`).
- LSP profiles exist for Go, Java, JavaScript, TypeScript, Python, Rust, C#,
  PHP, and Ruby for symbol and reference inspection.

## Building

```bash
cd /path/to/patchmap;

make build;

./bin/patchmap --help;
```

The build produces a CGO-free standalone binary.

## Quick start

```bash
# Analyse upgrade candidates for a local repository.
./bin/patchmap scan ./examples/safe-upgrade;

# Report source locations that block a pinned upgrade.
./bin/patchmap lint --to golang.org/x/text@v0.3.1 ./examples/breaking-api;

# Include reachable vulnerability locations.
./bin/patchmap lint --security ./examples/security-symbol;

# Generate a CycloneDX SBOM.
./bin/patchmap sbom --format json . > bom.json;

# Generate an SBOM through an ecosystem adapter without editing build files.
./bin/patchmap sbom --generator maven ./examples/java-maven;
./bin/patchmap sbom --generator cargo ./examples/cargo;
./bin/patchmap sbom --generator composer ./examples/composer;
./bin/patchmap sbom --generator gem ./examples/ruby;
```

## Documentation

| Document                                   | Contents                                                                                |
|--------------------------------------------|-----------------------------------------------------------------------------------------|
| [docs/ECOSYSTEMS.md](./docs/ECOSYSTEMS.md) | Capability matrix, manifest and CycloneDX adapters                                      |
| [docs/SCANNING.md](./docs/SCANNING.md)     | SBOM acquisition, release resolution, API/usage analysis, LSP profiles, verdicts, flags |
| [docs/LINTING.md](./docs/LINTING.md)       | Linter output, diagnostics, Go and non-Go LSP linting, CI usage                         |
| [docs/TESTING.md](./docs/TESTING.md)       | Unit tests, race tests, and Podman-backed end-to-end tests                              |
| [examples/README.md](./examples/README.md) | Runnable examples and container demos                                                   |

## Examples

Use-case demos:

- [`breaking-api`](./examples/breaking-api) wherein a used signature changed.
- [`safe-upgrade`](./examples/safe-upgrade) wherein an addition-only release.
- [`security-fix`](./examples/security-fix) wherein a stable API with a known vulnerability.
- [`security-symbol`](./examples/security-symbol) wherein a vulnerable exported symbol with a mapped call site.

Language and LSP demos:

- [`java-maven`](./examples/java-maven)
- [`java-gradle`](./examples/java-gradle)
- [`npm`](./examples/npm)
- [`python`](./examples/python)
- [`lsp-typescript`](./examples/lsp-typescript) — non-Go LSP linting

Every example has a `Containerfile` so it can run reproducibly with Podman:

```bash
cd /path/to/patchmap;

podman build -f examples/safe-upgrade/Containerfile -t patchmap-safe-upgrade .;
podman run --rm patchmap-safe-upgrade;
```

## Library Usage

```go
import (
	"context"

	"github.com/cookiengineer/patchmap/pkg/patchmap"
)

engine, err := patchmap.New(patchmap.DefaultConfig())
if err != nil {
	return err
}
sbom, err := engine.GenerateSBOM(context.Background(), ".")
report, err := engine.Scan(context.Background(), sbom, ".", patchmap.ScanOptions{})
```

The domain types are in `pkg/model`, language contracts in `pkg/support`, and
serialization lives in `internal/cdx`.

## Limitations

- Compile-time compatibility is not runtime compatibility.
- Reflection, plugins, `unsafe`, syscalls, C bridges, code generation, and
  unevaluated build tags can defeat static analysis.
- OSV symbol data is not always available; package-level reachability may be the
  best result.
- Non-Go semantic analysis depends on language-server capabilities and source
  availability.
- NuGet packages usually ship compiled assemblies rather than source, so NuGet
  supports SBOM, release, and vulnerability data but not assembly API diffs.
- Go major-version module path changes (`/v2`, `/v3`) are reported as migrations,
  not applied automatically.

## License

Patchmap is released under the MIT license. See [LICENSE.txt](./LICENSE.txt) for
the full license text.
