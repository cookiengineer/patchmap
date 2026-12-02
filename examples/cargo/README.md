# Rust / Cargo example

This minimal Cargo project has one direct dependency: `serde@1.0.200`.

It demonstrates the read-only Cargo manifest adapter:

- `Cargo.toml` provides the main package and direct dependencies;
- `Cargo.lock` provides resolved versions, checksums, and edges;
- no Cargo command is executed for SBOM generation.

## Local demo

From the repository root:

```bash
go run ./cmd/patchmap sbom --generator cargo --output /tmp/cargo-bom.json ./examples/cargo
```

The main component is `patchmap-cargo-example@1.0.0` and `serde` is a direct
component with a `SHA-256` checksum.

## Full scan

With `rust-analyzer` installed, `scan` also fetches crates.io releases and source
archives and compares the current and candidate APIs:

```bash
go run ./cmd/patchmap scan --to serde@1.0.203 ./examples/cargo
```

## Container demo

```bash
podman build -f examples/cargo/Containerfile -t patchmap-cargo .
podman run --rm patchmap-cargo
```

The container includes Rust and `rust-analyzer`:

```bash
podman run --rm patchmap-cargo lsp profiles
podman run --rm patchmap-cargo lsp symbols --profile rust .
```
