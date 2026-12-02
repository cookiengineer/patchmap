# Safe upgrade example

This module uses `github.com/google/uuid v1.5.0`:

```go
id := uuid.New()
fmt.Println(id.String(), uuid.MustParse(id.String()).Version())
```

`v1.6.0` is a minor release. Its exported API is compatible with the symbols this
repository uses; the only API change is an added `Max` constant. No used
function, method, type, field, or constant signature changed.

## Run it

From the repository root:

```bash
go run ./cmd/patchmap scan ./examples/safe-upgrade
```

Or, after `make build`:

```bash
./bin/patchmap scan ./examples/safe-upgrade
```

## Expected output

```text
SBOM: 1 components (main: example.com/safe-demo)
Vulnerabilities affecting current versions: 0

github.com/google/uuid v1.5.0 (latest v1.6.0)
  -> v1.6.0  compatible  delta=minor  confidence=high
     0 breaking, 1 added, 0 removed, 0 body changes
```

The verdict is `compatible`, not merely “semver says minor”. patchmap checked the
symbols this module actually references: `uuid.New`, `uuid.MustParse`,
`UUID.String`, and `UUID.Version`. None of them changed.

## Inspect just the API difference

```bash
go run ./cmd/patchmap diff github.com/google/uuid v1.5.0 v1.6.0
```

```text
github.com/google/uuid v1.5.0 -> v1.6.0
summary: 1 packages, 0 breaking, 1 added, 0 removed, 0 body changes

github.com/google/uuid
    added         github.com/google/uuid:Max
      symbol added
```

## What to take away

An addition-only release is a safe upgrade for this repository. patchmap can
still report the new symbol so reviewers know what changed, but it does not
invent a risk where the used API is unchanged.

## Container demo

Build from the repository root:

```bash
podman build -f examples/safe-upgrade/Containerfile -t patchmap-safe-upgrade .
podman run --rm patchmap-safe-upgrade
```

The container includes the Go toolchain needed by `go/packages`, so the full
scan runs without installing Go or patchmap locally. Network access is required
for the Go module proxy.

### LSP in the container

The runtime image includes `gopls`:

```bash
podman run --rm patchmap-safe-upgrade lsp profiles
podman run --rm patchmap-safe-upgrade lsp symbols --profile go .
```
