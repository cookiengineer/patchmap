# Node.js / npm example

This project is a minimal npm package with one direct dependency:

```text
lodash@4.17.21
```

It demonstrates the npm adapter:

- patchmap runs `cyclonedx-npm` with `--package-lock-only`;
- no `package.json` modification is required;
- the SBOM is written to a temporary file and read back.

## Local demo

Requires Node.js 20.18+ and npm 9+.

From the repository root:

```bash
go run ./cmd/patchmap sbom --generator npm --output /tmp/npm-bom.json ./examples/npm
```

Expected main component:

```text
patchmap-npm-example@1.0.0
```

Expected dependency component:

```text
lodash@4.17.21
```

## Container demo

Build from the repository root:

```bash
podman build -f examples/npm/Containerfile -t patchmap-npm .
podman run --rm patchmap-npm
```

The container preinstalls the pinned `@cyclonedx/cyclonedx-npm` tool and prints
the generated CycloneDX JSON to stdout.

## Notes

- The adapter refuses to run an implicit `npm install` when neither a lockfile nor
  `node_modules` exists.
- `package.json` and `package-lock.json` are not modified.
- This example demonstrates SBOM acquisition. JavaScript/TypeScript API and usage
  analysis is still handled by the future LSP integration.

### LSP in the container

The image includes TypeScript and `typescript-language-server`:

```bash
podman run --rm patchmap-npm lsp profiles
podman run --rm patchmap-npm lsp symbols --profile javascript .
```
