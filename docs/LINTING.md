# Linting with patchmap

`patchmap lint` is a linter-style command that reports source locations that
block an upgrade. It answers:

> What exactly must change in this repository before this dependency upgrade is safe?

## Quick start

```bash
# Pin a candidate version for deterministic diagnostics.
patchmap lint --to golang.org/x/text@v0.3.1 ./examples/breaking-api

# Include reachable vulnerability locations.
patchmap lint --security --to golang.org/x/crypto@v0.31.0 ./examples/security-symbol

# Let patchmap choose the best recommended candidate per component.
patchmap lint ./examples/breaking-api

# Machine-readable diagnostics
patchmap lint --to golang.org/x/text@v0.3.1 --format json ./examples/breaking-api

# GitHub Actions annotations
patchmap lint --to golang.org/x/text@v0.3.1 --format github ./examples/breaking-api
```

## Output

Text format:

```text
main.go:13:26: error [breaking-signature] golang.org/x/text/message/pipeline:Extract changed and is used by the repository: signature changed; upgrade golang.org/x/text v0.3.0 -> v0.3.1 [old: func(c *Config) (*Locale, error); new: func(c *Config) (*State, error)]
```

Each diagnostic contains:

| Field | Meaning |
| --- | --- |
| `file`, `line`, `column` | Exact source location |
| `severity` | `error`, `warning`, or `info` |
| `code` | Diagnostic category |
| `message` | Human-readable explanation |
| `component` | Dependency being upgraded |
| `symbol` | Changed API symbol |
| `old`, `new` | Before/after signature or type |
| `details` | Field, interface, or body change details |
| `candidate` | Candidate release |
| `finding_id` | Advisory ID for vulnerability diagnostics |

Diagnostic codes include:

- `breaking-signature`
- `breaking-type`
- `breaking-field`
- `breaking-interface`
- `breaking-const`
- `breaking-removed`
- `unkeyed-literal-field-added`
- `behavior-change`
- `vulnerability-reachable`

## How diagnostics are selected

For each component:

1. patchmap finds a candidate release, either from `--to` or from the best
   recommended candidate.
2. It fetches and snapshots the current and candidate API.
3. It maps used symbols to the requiring repository.
4. It emits diagnostics only for breaking changes that affect actual usage.
5. It optionally adds reachable vulnerability diagnostics with `--security`.

Unused breaking changes are not reported as line diagnostics because they do not
require a source change in this repository.

## Go behavior

Go linting uses native `go/packages` and AST/type analysis:

- function and method signature changes;
- type and underlying type changes;
- struct field additions/removals/type changes;
- interface method changes;
- generic type parameter/constraint changes;
- unkeyed struct literals;
- interface implementations;
- function/method body changes as warnings;
- reachable OSV advisory symbols.

Example:

```bash
patchmap lint --to golang.org/x/text@v0.3.1 ./examples/breaking-api
```

Exit code `1`, with a diagnostic at `main.go:13`.

## Non-Go LSP linting

Non-Go linting compares a current and candidate dependency source tree through a
language server, then uses LSP references to find affected repository code.

```bash
patchmap lint \
  --profile typescript \
  --module example-lib \
  --from-source vendor/lib \
  --to-source .candidate/lib \
  ./examples/lsp-typescript
```

Flags:

| Flag | Meaning |
| --- | --- |
| `--profile` | `go`, `java`, `javascript`, `typescript`, `python`, `rust`, `csharp`, `php`, or `ruby` |
| `--module` | Module/package identity used in symbol keys |
| `--from-source` | Current dependency source directory |
| `--to-source` | Candidate dependency source directory |
| `--current-version` | Label for the current version |
| `--candidate-version` | Label for the candidate version |

The provider:

1. extracts symbols from both source trees using LSP;
2. diffs the API;
3. finds references for changed declarations in the repository;
4. emits diagnostics at the referencing source locations.

Current status:

- TypeScript source-pair linting is covered by container E2E tests.
- The same mechanism is available for Java, JavaScript, Python, Rust, C#, PHP,
  and Ruby profiles.
- Java is experimental because jdtls requires a resolved project/classpath.
- C# is experimental because csharp-ls requires a restored project.
- PHP and Ruby symbol visibility is heuristic.
- Cargo, Composer, and RubyGems `scan` fetch dependency sources automatically.
  Maven, npm, PyPI, and NuGet source-pair linting still uses explicit source
  directories.

## Flags

| Flag | Meaning |
| --- | --- |
| `--to` | Candidate version as `module@version`; repeatable |
| `--security` | Include reachable vulnerability diagnostics |
| `--include-tests` | Include test files in usage analysis |
| `--format` | `text`, `json`, or `github` |
| `--fail-on` | `none`, `warning`, or `error` (default `error`) |
| `--sbom` | Existing SBOM file, or `auto` |
| `--repo` | Repository for usage analysis when using `--sbom` |
| `--generator` | SBOM generator for non-SBOM input |
| `--profile`, `--from-source`, `--to-source`, `--module` | Non-Go source-pair LSP linting |
| `--current-version`, `--candidate-version` | Version labels for LSP diagnostics |

Common flags such as `--cache-dir`, `--offline`, `--goos`, `--goarch`, and
`--timeout` are also available.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No diagnostics at or above `--fail-on` |
| `1` | Lint findings |
| `2` | Usage error |
| `3` | Internal error |

CI examples:

```bash
# Fail on errors only
patchmap lint --fail-on error .

# Fail on warnings too
patchmap lint --fail-on warning .

# Produce GitHub annotations
patchmap lint --format github --fail-on error .
```

## Vulnerability diagnostics

`--security` adds diagnostics for advisories whose affected symbols are actually
used:

```text
main.go:11:39: error [vulnerability-reachable] GHSA-v778-237x-gjrc affects ...; fixed in v0.31.0; reachability=used
```

The example repository
[security-symbol](../examples/security-symbol) demonstrates this with
`golang.org/x/crypto/ssh`.

Not every advisory has symbol-level data. Package-level findings may be reported
without a precise line location or may only appear in `scan` output.

## Container demos

The example containers contain the linter and the needed toolchains:

```bash
podman run --rm patchmap-breaking-api \
  lint --to golang.org/x/text@v0.3.1 .

podman run --rm patchmap-security-symbol \
  lint --security --to golang.org/x/crypto@v0.31.0 .

podman run --rm patchmap-lsp-typescript
```

## Limitations

- Compile-time compatibility is not runtime compatibility.
- Go diagnostics are stronger than LSP-based non-Go diagnostics.
- Language-server hover and reference quality varies.
- LSP source-pair linting needs explicit current/candidate source trees.
- Cargo, Composer, and RubyGems `scan` can fetch sources automatically; their
  LSP servers must be installed.
- NuGet assembly API diffing is not supported yet.

See [SCANNING.md](./SCANNING.md) for SBOM, release, and scan details.
