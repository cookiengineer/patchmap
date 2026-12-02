# patchmap examples

These examples demonstrate the three main outcomes of a patchmap scan:

| Example | Dependency | Expected result |
| --- | --- | --- |
| [`breaking-api`](./breaking-api) | `golang.org/x/text v0.3.0` | A used function signature changed, so upgrades are `incompatible`. |
| [`safe-upgrade`](./safe-upgrade) | `github.com/google/uuid v1.5.0` | The dependency only adds API, so the upgrade is `compatible`. |
| [`security-fix`](./security-fix) | `github.com/yuin/goldmark v1.4.13` | A stable API with a known vulnerability; a later release fixes it. |

Each example is a normal Go module. The examples are intentionally independent
from the main `patchmap` module and are ignored by builds and tests in the
repository root.

## Prerequisites

- Go 1.27 or newer.
- A network connection for module downloads and OSV queries, or a warm patchmap
  cache when using `--offline`.

Build patchmap once:

```bash
make build
```

Then run any example from the repository root:

```bash
./bin/patchmap scan ./examples/safe-upgrade
```

Alternatively, use `go run`:

```bash
go run ./cmd/patchmap scan ./examples/safe-upgrade
```

Run all three examples with:

```bash
./examples/run.sh
```

## A note about expected output

The example READMEs show representative output from the current OSV data and the
current latest releases. Advisory data and release lists are live inputs, so the
exact list of candidates and vulnerabilities may change over time. The
compatibility verdicts for the pinned versions are the important part of each
example.

## Why these examples use `go.mod` and `go.sum`

`patchmap` analyses the repository's real imports and type information with
`go/packages`. Keeping `go.mod` and `go.sum` checked in makes the demonstration
reproducible and lets `go build` verify that each example compiles with its
pinned dependency before it is upgraded.
