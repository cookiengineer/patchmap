# Security fix example

This module uses `github.com/yuin/goldmark v1.4.13`:

```go
if err := goldmark.Convert([]byte("# patchmap\n"), &output); err != nil {
	panic(err)
}
```

`v1.4.13` is affected by **GO-2026-5320** / **CVE-2026-5160** /
**GHSA-c97m-vxhj-p7j6**, a cross-site scripting issue fixed in `v1.7.17`.

The example only uses `goldmark.Convert`, which keeps the same signature across
the fixed releases. patchmap therefore reports a compatible upgrade that fixes
the advisory.

## Run it

From the repository root:

```bash
go run ./cmd/patchmap scan ./examples/security-fix
```

Or, after `make build`:

```bash
./bin/patchmap scan ./examples/security-fix
```

## Expected output

```text
SBOM: 1 components (main: example.com/security-demo)
Vulnerabilities affecting current versions: 1

- GO-2026-5320 [imported] Cross-site Scripting (XSS) in github.com/yuin/goldmark (fixed in v1.7.17)

github.com/yuin/goldmark v1.4.13 (latest v1.8.7)
  -> v1.4.15  compatible_with_caveats  delta=patch  confidence=high
     0 breaking, 0 added, 0 removed, 0 body changes; 1 vulnerabilities remain
     - GO-2026-5320 still affects v1.4.15
  -> v1.7.17  compatible  delta=minor  confidence=high
     0 breaking, 0 added, 0 removed, 0 body changes; 1 vulnerabilities fixed
     - GO-2026-5320 is fixed by v1.7.17
  -> v1.8.7  compatible  delta=minor  confidence=high
     0 breaking, 0 added, 0 removed, 0 body changes; 1 vulnerabilities fixed
     - GO-2026-5320 is fixed by v1.8.7
```

The `v1.4.15` candidate is a useful part of the demo: it is the latest patch in
the current line, but it does **not** contain the security fix, so patchmap marks
it `compatible_with_caveats` and explicitly reports the remaining advisory.

## Restrict to security fixes

```bash
go run ./cmd/patchmap scan --security-only ./examples/security-fix
```

This limits the candidate list to releases that satisfy a known fixed version.
The expected result includes `v1.7.17` rather than every newer release.

## Use it as a CI gate

```bash
go run ./cmd/patchmap scan --fail-on vulnerability ./examples/security-fix
```

The command exits with status `1` because the current version has a reachable
vulnerability. This is suitable for a CI job that should fail until the
dependency is upgraded.

## What to take away

patchmap combines vulnerability intelligence with release and API analysis. It
can say not only “there is a CVE”, but also:

- whether the affected package or symbol is imported or used;
- which candidate releases fix it;
- whether upgrading to that release is compatible with the repository's usage;
- whether a smaller patch release leaves the vulnerability in place.

## Container demo

Build from the repository root:

```bash
podman build -f examples/security-fix/Containerfile -t patchmap-security-fix .
podman run --rm patchmap-security-fix
```

The container includes the Go toolchain needed by `go/packages`, so the full
scan runs without installing Go or patchmap locally. Network access is required
for the Go module proxy and OSV.

### LSP in the container

The runtime image includes `gopls`:

```bash
podman run --rm patchmap-security-fix lsp profiles
podman run --rm patchmap-security-fix lsp symbols --profile go .
```
