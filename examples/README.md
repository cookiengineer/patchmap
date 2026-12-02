# patchmap examples

These examples demonstrate both upgrade analysis and SBOM acquisition across the
supported language adapters.

## Examples

| Language | Example | Demonstrates |
| --- | --- | --- |
| Go | [`breaking-api`](./breaking-api) | A used function signature changed, so the upgrade is `incompatible`. |
| Go | [`safe-upgrade`](./safe-upgrade) | The dependency only adds API, so the upgrade is `compatible`. |
| Go | [`security-fix`](./security-fix) | A stable API with a known vulnerability; a later release fixes it. |
| Go | [`security-symbol`](./security-symbol) | A vulnerable exported symbol with a mapped call site. |
| Java (Maven) | [`java-maven`](./java-maven) | Maven SBOM generation without editing `pom.xml`. |
| Java (Gradle) | [`java-gradle`](./java-gradle) | Gradle SBOM generation through a temporary init script. |
| JavaScript / TypeScript (npm) | [`npm`](./npm) | npm SBOM generation from `package-lock.json`. |
| Python | [`python`](./python) | Python SBOM generation from `requirements.txt`. |
| Rust (Cargo) | [`cargo`](./cargo) | Cargo SBOM generation from `Cargo.lock`. |
| .NET (NuGet) | [`nuget`](./nuget) | NuGet SBOM generation from `packages.lock.json`. |
| PHP (Composer) | [`composer`](./composer) | Composer SBOM generation from `composer.lock`. |
| Ruby (RubyGems) | [`ruby`](./ruby) | RubyGems SBOM generation from `Gemfile.lock`. |
| TypeScript | [`lsp-typescript`](./lsp-typescript) | LSP linting of a breaking signature against local current/candidate sources. |

Each directory has its own `README.md` with the expected output and a
`Containerfile` for a reproducible demo.

The Go examples are normal Go modules and are intentionally independent from the
main `patchmap` module. The non-Go examples are minimal projects for their
package manager or build system.

## Containerized demos

The recommended way to run the examples is Podman. Every example builds patchmap
from source inside the image and installs only the language toolchain needed for
that demo.

From the repository root:

```bash
# Go scan demo
podman build -f examples/safe-upgrade/Containerfile -t patchmap-safe-upgrade .
podman run --rm patchmap-safe-upgrade

# Maven SBOM demo
podman build -f examples/java-maven/Containerfile -t patchmap-java-maven .
podman run --rm patchmap-java-maven

# Gradle SBOM demo
podman build -f examples/java-gradle/Containerfile -t patchmap-java-gradle .
podman run --rm patchmap-java-gradle

# npm SBOM demo
podman build -f examples/npm/Containerfile -t patchmap-npm .
podman run --rm patchmap-npm

# Python SBOM demo
podman build -f examples/python/Containerfile -t patchmap-python .
podman run --rm patchmap-python

# Cargo SBOM demo
podman build -f examples/cargo/Containerfile -t patchmap-cargo .
podman run --rm patchmap-cargo

# NuGet SBOM demo
podman build -f examples/nuget/Containerfile -t patchmap-nuget .
podman run --rm patchmap-nuget

# Composer SBOM demo
podman build -f examples/composer/Containerfile -t patchmap-composer .
podman run --rm patchmap-composer

# Ruby SBOM demo
podman build -f examples/ruby/Containerfile -t patchmap-ruby .
podman run --rm patchmap-ruby
```

The build context must be the repository root (`-f ... .`) so the
Containerfiles can copy the patchmap source.

The Go containers run `patchmap scan`; the Maven, Gradle, npm, and Python
containers run `patchmap sbom` with the corresponding generator.

The images also install the matching LSP server where one exists:

```bash
podman run --rm patchmap-safe-upgrade lsp profiles
podman run --rm patchmap-java-maven lsp symbols --profile java .
podman run --rm patchmap-java-gradle lsp symbols --profile java .
podman run --rm patchmap-npm lsp symbols --profile javascript .
podman run --rm patchmap-python lsp symbols --profile python .
podman run --rm patchmap-cargo lsp symbols --profile rust .
podman run --rm patchmap-nuget lsp symbols --profile csharp .
podman run --rm patchmap-composer lsp symbols --profile php .
podman run --rm patchmap-ruby lsp symbols --profile ruby .
```

## Local demos

Build patchmap once:

```bash
make build
```

For a Go example:

```bash
./bin/patchmap scan ./examples/safe-upgrade
```

For an external SBOM example:

```bash
./bin/patchmap sbom --generator maven --output /tmp/maven-bom.json ./examples/java-maven
./bin/patchmap sbom --generator gradle --output /tmp/gradle-bom.json ./examples/java-gradle
./bin/patchmap sbom --generator npm --output /tmp/npm-bom.json ./examples/npm
./bin/patchmap sbom --generator python --output /tmp/python-bom.json ./examples/python
./bin/patchmap sbom --generator cargo --output /tmp/cargo-bom.json ./examples/cargo
./bin/patchmap sbom --generator nuget --output /tmp/nuget-bom.json ./examples/nuget
./bin/patchmap sbom --generator composer --output /tmp/composer-bom.json ./examples/composer
./bin/patchmap sbom --generator gem --output /tmp/ruby-bom.json ./examples/ruby
```

Local execution requires the corresponding toolchain (`mvn`, `gradle`,
`cyclonedx-npm`, or `cyclonedx-py`). The containers avoid that requirement.

Run all Go use-case examples with:

```bash
./examples/run.sh
```

## A note about expected output

The example READMEs show representative output from current OSV data and current
release lists. Advisory data and release lists are live inputs, so the exact list
of candidates and vulnerabilities may change over time. The compatibility
verdicts for the pinned versions are the important part of each Go example.

## Why the Go examples use `go.mod` and `go.sum`

`patchmap` analyses the repository's real imports and type information with
`go/packages`. Keeping `go.mod` and `go.sum` checked in makes the demonstration
reproducible and lets `go build` verify that each Go example compiles with its
pinned dependency before it is upgraded.
