# Symbol-level vulnerability example

This example uses `golang.org/x/crypto v0.30.0` and calls an exported vulnerable
symbol:

```go
ssh.NewServerConn(nil, config)
```

`GO-2024-3321` affects `ssh.NewServerConn` and `ServerConfig.PublicKeyCallback`
in `golang.org/x/crypto/ssh` and is fixed in `v0.31.0`.

The demo is intentionally compile-only: passing `nil` to `NewServerConn` is not
meaningful at runtime, but it produces a direct call site for vulnerability
mapping.

## Local demo

From the repository root:

```bash
go run ./cmd/patchmap lint --security --to golang.org/x/crypto@v0.31.0 ./examples/security-symbol
```

Expected diagnostic:

```text
main.go:11:8: error [vulnerability-reachable] GO-2024-3321 affects ...
```

## Container demo

```bash
podman build -f examples/security-symbol/Containerfile -t patchmap-security-symbol .
podman run --rm patchmap-security-symbol
```

The default command runs a scan. Run the linter with:

```bash
podman run --rm patchmap-security-symbol lint --security --to golang.org/x/crypto@v0.31.0 .
```

The runtime image includes `gopls`:

```bash
podman run --rm patchmap-security-symbol lsp symbols --profile go .
```
