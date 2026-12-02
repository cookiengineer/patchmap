# Ecosystem support matrix

Patchmap keeps SBOM acquisition, vulnerability lookup, release resolution,
source fetching, and API/usage analysis as separate capabilities.

## Capabilities

| Ecosystem | Manifest SBOM | CycloneDX adapter | OSV | Releases | Source | API diff / usage | LSP profile |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Go | native | — | yes | proxy.golang.org | module zip | native `go/packages` | `go` |
| Java | Maven/Gradle | `maven`, `gradle` | yes | no | no | source-pair LSP | `java` |
| npm | npm | `npm` | yes | no | no | source-pair LSP | `javascript`, `typescript` |
| PyPI | Python | `python` | yes | no | no | source-pair LSP | `python` |
| Cargo | `cargo` | `cyclonedx-cargo` | yes | crates.io | `.crate` | LSP | `rust` |
| NuGet | `nuget` | `cyclonedx-dotnet` | yes | NuGet flat container | — | not yet | `csharp` |
| Composer | `composer` | `cyclonedx-composer` | yes | Packagist | dist zip | LSP | `php` |
| RubyGems | `gem` | `cyclonedx-ruby` | yes | RubyGems API | `.gem` | LSP | `ruby` |

## Manifest adapters

Manifest adapters are read-only and do not execute package managers:

- `cargo`: `Cargo.toml`, `Cargo.lock`
- `nuget`: project files, `packages.lock.json`
- `composer`: `composer.json`, `composer.lock`
- `gem`: gemspec, `Gemfile.lock`

They are preferred by `--generator auto` because they work offline and do not
write build artifacts.

## CycloneDX adapters

- `cyclonedx-cargo`: `cargo-cyclonedx`
- `cyclonedx-dotnet`: `dotnet-CycloneDX`
- `cyclonedx-composer`: the `cyclonedx-php-composer` Composer plugin
- `cyclonedx-ruby`: the `cyclonedx-ruby` gem

These are trusted external tools and may write build artifacts. Select them
explicitly with `--generator`.

## Why NuGet does not have API diffing

NuGet packages normally ship compiled assemblies in `.nupkg` archives, not
source. Symbol extraction would require assembly metadata inspection or a tool
such as `Microsoft.DotNet.ApiCompat`. NuGet therefore reports SBOM, release, and
vulnerability data, while API diffing remains unsupported.
