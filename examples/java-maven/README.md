# Java / Maven example

This project is a minimal Maven module with one direct dependency:

```text
org.slf4j:slf4j-api:2.0.13
```

It demonstrates the Maven adapter:

- patchmap invokes the pinned `cyclonedx-maven-plugin` goal directly;
- no `pom.xml` modification is required;
- the generated SBOM is read back as a CycloneDX document.

## Local demo

Requires JDK 17+ and Maven 3.9+.

From the repository root:

```bash
go run ./cmd/patchmap sbom --generator maven --output /tmp/maven-bom.json ./examples/java-maven
```

Expected main component:

```text
com.example:patchmap-maven-example@1.0.0
```

Expected dependency component:

```text
org.slf4j:slf4j-api@2.0.13
```

## Container demo

Build from the repository root so the Containerfile can use the patchmap source:

```bash
podman build -f examples/java-maven/Containerfile -t patchmap-java-maven .
podman run --rm patchmap-java-maven
```

The container prints the generated CycloneDX JSON to stdout.

## Locating an existing Maven SBOM

If a build already wrote a `target/bom.json`, patchmap can find it without
regenerating:

```bash
go run ./cmd/patchmap sbom --locate ./examples/java-maven
```

## Notes

- Maven may create `target/` and download plugins/dependencies into its local
  cache. It does not modify `pom.xml`.
- The first run requires network access to Maven Central and the Go module proxy.
- This example demonstrates SBOM acquisition. Non-Go API/usage analysis is still
  handled by the future LSP integration.

### LSP in the container

The image includes Eclipse JDT Language Server (`jdtls`):

```bash
podman run --rm patchmap-java-maven lsp profiles
podman run --rm patchmap-java-maven lsp symbols --profile java .
```

Java LSP support is experimental. The first run may take a while while jdtls
imports the Maven project.
