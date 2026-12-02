# Breaking API example

This module uses `golang.org/x/text v0.3.0` and calls
`pipeline.Extract`:

```go
locale, err := pipeline.Extract(config)
```

In `golang.org/x/text v0.3.1`, that function changed from:

```go
func Extract(c *Config) (*Locale, error)
```

to:

```go
func Extract(c *Config) (*State, error)
```

The example still compiles with v0.3.0, but the upgrade is a compile-time break
because the code consumes the returned `*Locale` and uses its fields. It is a
compile-time demo; it is not intended to perform real translation extraction.

Because `pipeline` imports `golang.org/x/tools`, the full SBOM also contains
transitive dependencies. The report below focuses on the `golang.org/x/text`
section, which is the dependency under test.

## Run it

From the repository root:

```bash
go run ./cmd/patchmap scan ./examples/breaking-api
```

Or, after `make build`:

```bash
./bin/patchmap scan ./examples/breaking-api
```

## Expected output

The full report also includes transitive dependencies. The relevant section is:

```text
golang.org/x/text v0.3.0 (latest v0.44.0)
  -> v0.3.3  incompatible  delta=patch  confidence=high
     4 breaking, 7 added, 1 removed, 3 body changes; 1 vulnerabilities fixed; 4 vulnerabilities remain
     - golang.org/x/text/message/pipeline:Extract changed and is used by the repository
       at main.go:13 (main)
     - golang.org/x/text/message/pipeline:Generate changed but is not used by the repository
     - golang.org/x/text/message/pipeline:Locale changed but is not used by the repository
     - golang.org/x/text/message/pipeline:Rewrite changed but is not used by the repository
```

The same verdict appears for the later `v0.3.7`, `v0.3.8`, `v0.39.0`, and
`v0.41.0` candidates. This is important: the dependency has security fixes
available, but none of them are safe for this repository without changing the
call site.

## Inspect just the API difference

```bash
go run ./cmd/patchmap diff golang.org/x/text v0.3.0 v0.3.1
```

Expected highlights:

```text
golang.org/x/text/message/pipeline
  ! changed       golang.org/x/text/message/pipeline:Extract
      signature changed
      implementation body changed
  ! changed       golang.org/x/text/message/pipeline:Generate
      signature changed
      implementation body changed
  ! removed       golang.org/x/text/message/pipeline:Locale
      symbol removed
```

## What to take away

Patchmap does not only compare version numbers. It reports that the specific
symbol this repository calls has an incompatible signature. Removing or changing
unused symbols is reported separately and does not automatically make the
upgrade unsafe for this repository.

## Container demo

Build from the repository root:

```bash
podman build -f examples/breaking-api/Containerfile -t patchmap-breaking-api .
podman run --rm patchmap-breaking-api
```

The container includes the Go toolchain needed by `go/packages`, so the full
scan runs without installing Go or patchmap locally. Network access is required
for the Go module proxy and OSV.

### LSP in the container

The runtime image includes `gopls`:

```bash
podman run --rm patchmap-breaking-api lsp profiles
podman run --rm patchmap-breaking-api lsp symbols --profile go .
```
