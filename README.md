# patchmap

Patchmap analyses dependencies for compatibility and security,
and provides an upgrade path by mapping breaking changes back
to the AST of the source code.

### Features

How does it work? Here's an example for a Go codebase, you can
try it out yourself with the provided [examples](./examples) in
this repository.

1. patchmap generates a CycloneDX 1.7 SBOM.
2. patchmap fetches published dependency releases from a Go module proxy.
3. patchmap compares exported APIs between the current and the candidate releases.
4. patchmap uses `go/packages` type information to find the symbols the repository actually references.
5. patchmap queries OSV for vulnerabilities and correlate advisory symbols with the actual usage.
6. patchmap reports whether an upgrade is compatible for the analysed usage, and which vulnerabilities it fixes or leaves behind.

The core engine is language-neutral and uses LSP adapters to diff
language-specific changes and their AST. Each of the supported
languages have to be implemented in [pkg/support](./pkg/support)
to fulfill the required public interfaces.

## Language Support

| Language | Adapter | Example |
| --- | --- | --- |
| Go | [golang](./pkg/support/golang) | [safe-upgrade](./examples/safe-upgrade) |
| Java (Maven) | [maven](./pkg/support/maven) | [java-maven](./examples/java-maven) |
| Java (Gradle) | [gradle](./pkg/support/gradle) | [java-gradle](./examples/java-gradle) |
| JavaScript / TypeScript (npm) | [npm](./pkg/support/npm) | [npm](./examples/npm) |
| Python | [python](./pkg/support/python) | [python](./examples/python) |

Go currently has native SBOM, API, and usage analysis. Maven, Gradle, npm, and
Python currently provide SBOM acquisition; their API/usage analysis will use the
planned LSP integration. More Go use-case examples are available in
[examples/breaking-api](./examples/breaking-api) and
[examples/security-fix](./examples/security-fix).

## Building

In order to build a dependency free standalone binary, you
should build it using the provided `Makefile`.

```bash
cd /path/to/patchmap;

# Build the patchmap program
make build;

# Show the usage instructions
./bin/patchmap;
```

## Usage

```bash
# Generate a CycloneDX SBOM for a Go module.
patchmap sbom --format json . > bom.json;

# Show the exported API of a module release.
patchmap inspect golang.org/x/text@v0.3.0;

# Compare two releases.
patchmap diff golang.org/x/text v0.3.0 v0.3.1;

# Analyse upgrade candidates for a local repository.
patchmap scan .;

# Analyse an existing SBOM without repository usage data.
patchmap scan --sbom bom.json .;

# Locate SBOMs already generated in a project tree.
patchmap sbom --locate .;

# Generate an SBOM with an external build-system adapter.
patchmap sbom --generator maven .;
```

External generators run the official CycloneDX tool inside the project without
editing manifests or build scripts. Maven and Gradle write build artifacts, and
npm/Python adapters prefer lockfiles/environments. The current adapters are
`maven`, `gradle`, `npm`, and `python`; Go uses patchmap's native generator.

Useful flags:

- `--cache-dir` sets the cache location (defaults to the user cache directory)
- `--offline` uses only cached module sources and advisories
- `--include-tests` includes test files in usage analysis
- `--include-prerelease` includes prerelease candidates
- `--security-only` only considers versions that fix known vulnerabilities
- `--fail-on breaking|vulnerability` allows to use this in CI/CD build workflows
- `--format text|json|md` changes the report format for `scan` and `diff`

## Message / Error Types

- `compatible` means there is no breaking change in used API and no known caveats.
- `compatible_with_caveats` means that it is compile-compatible, but has implementation changes like remaining vulnerabilities, unverified data, or an incomplete (static) usage analysis.
- `incompatible` means a used breaking API change exists.
- `unknown` means that there is insufficient usage analysis data.

## Limitations

- Compile time compatibility is not runtime compatibility.
- Reflections, plugins, `unsafe`, syscalls, pointers, C bridges, code generation,
  and unevaluated build tags can defeat static analysis.
- OSV symbol data is not always available. The module-level findings are reported
  as `imported` when only the module is known to be used.
- Go major-version module path changes (`/v2`, `/v3`) are reported as migrations,
  not applied automatically.
- External CycloneDX tools and the Go toolchain are trusted executables.

## Examples

Runnable demos in the [examples](./examples) folder:

- `examples/breaking-api` has a used function signature changed, so the upgrade is incompatible.
- `examples/safe-upgrade` has an addition-only release that is compatible with the repository's usage.
- `examples/security-fix` has a stable API with a known vulnerability and a compatible fixed release.
- `examples/java-maven`, `examples/java-gradle`, `examples/npm`, and
  `examples/python` demonstrate SBOM acquisition for the other adapters.

Run all three Go examples with the helper script, which also demonstrates the usage of `patchmap` for this:

```bash
cd /path/to/patchmap;

./examples/run.sh;
```

See the [examples/README.md](./examples/README.md) for details and expected output.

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

The domain types are in `pkg/model`, and language integration contracts are in
`pkg/support`.

## License

Patchmap is released under the MIT license. See
[LICENSE.txt](./LICENSE.txt) for the full license text.

