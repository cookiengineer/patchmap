# Java / Gradle example

This project is a minimal Gradle application with one direct dependency:

```text
org.slf4j:slf4j-api:2.0.13
```

It demonstrates the Gradle adapter:

- patchmap generates a temporary Gradle init script;
- the init script applies the pinned CycloneDX Gradle plugin;
- no `build.gradle` or `settings.gradle` modification is required.

## Local demo

Requires JDK 17+ and Gradle 8.4+.

From the repository root:

```bash
go run ./cmd/patchmap sbom --generator gradle --output /tmp/gradle-bom.json ./examples/java-gradle
```

Expected main component:

```text
com.example:patchmap-gradle-example@1.0.0
```

Expected dependency component:

```text
org.slf4j:slf4j-api@2.0.13
```

## Container demo

Build from the repository root:

```bash
podman build -f examples/java-gradle/Containerfile -t patchmap-java-gradle .
podman run --rm patchmap-java-gradle
```

The container prints the generated CycloneDX JSON to stdout.

## Locating an existing Gradle SBOM

Gradle writes the aggregate SBOM to:

```text
build/reports/cyclonedx/bom.json
```

Patchmap can locate it:

```bash
go run ./cmd/patchmap sbom --locate ./examples/java-gradle
```

## Notes

- Gradle may create `build/` and download plugins/dependencies. It does not
  modify `build.gradle` or `settings.gradle`.
- The first run requires network access to the Gradle Plugin Portal, Maven
  Central, and the Go module proxy.
- This example demonstrates SBOM acquisition. Non-Go API/usage analysis is still
  handled by the future LSP integration.

### LSP in the container

The image includes Eclipse JDT Language Server (`jdtls`):

```bash
podman run --rm patchmap-java-gradle lsp profiles
podman run --rm patchmap-java-gradle lsp symbols --profile java .
```

Java LSP support is experimental. The first run may take a while while jdtls
imports the Gradle project.
