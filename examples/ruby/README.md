# Ruby / RubyGems example

This minimal gem project depends on `rack@3.0.0`.

It demonstrates the read-only RubyGems manifest adapter:

- the gemspec provides the main package identity;
- `Gemfile.lock` provides resolved versions, dependency edges, and checksums;
- local `PATH` specs are treated as the project, not as external components.

## Local demo

```bash
go run ./cmd/patchmap sbom --generator gem --output /tmp/ruby-bom.json ./examples/ruby
```

## Full scan

With `ruby-lsp` installed:

```bash
go run ./cmd/patchmap scan --to rack@3.0.1 ./examples/ruby
```

`scan` fetches RubyGems version metadata and `.gem` archives, then uses the
`ruby` LSP profile to compare the current and candidate APIs.

## Container demo

```bash
podman build -f examples/ruby/Containerfile -t patchmap-ruby .
podman run --rm patchmap-ruby
```

The container includes Ruby and `ruby-lsp`:

```bash
podman run --rm patchmap-ruby lsp profiles
podman run --rm patchmap-ruby lsp symbols --profile ruby .
```
