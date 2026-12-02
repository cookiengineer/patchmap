# PHP / Composer example

This minimal Composer project depends on `monolog/monolog@3.6.0` and
`psr/log@3.0.0`.

It demonstrates the read-only Composer manifest adapter:

- `composer.json` provides the main package and direct requirements;
- `composer.lock` provides resolved versions, hashes, and dependency edges;
- platform packages such as `php` and `ext-*` are ignored.

## Local demo

```bash
go run ./cmd/patchmap sbom --generator composer --output /tmp/composer-bom.json ./examples/composer
```

## Full scan

With `intelephense` installed:

```bash
go run ./cmd/patchmap scan --to monolog/monolog@3.7.0 ./examples/composer
```

`scan` fetches Packagist version metadata and distribution archives, then uses
the `php` LSP profile to compare the current and candidate APIs.

## Container demo

```bash
podman build -f examples/composer/Containerfile -t patchmap-composer .
podman run --rm patchmap-composer
```

The container includes Composer, PHP, and Intelephense:

```bash
podman run --rm patchmap-composer lsp profiles
podman run --rm patchmap-composer lsp symbols --profile php .
```
