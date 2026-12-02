# TypeScript LSP lint example

This example demonstrates source-pair LSP linting:

- current library source: `vendor/lib`
- candidate breaking source: `.candidate/lib`
- candidate compatible source: `.candidate-safe/lib`
- repository usage: `src/main.ts`

The current API is:

```ts
export function greet(name: string): string
```

The breaking candidate is:

```ts
export function greet(name: string, punctuation: string): string
```

## Local demo

Requires Node.js 20+, TypeScript 5.9, and `typescript-language-server`.

```bash
go run ./cmd/patchmap lint \
  --profile typescript \
  --module example-lib \
  --from-source vendor/lib \
  --to-source .candidate/lib \
  ./examples/lsp-typescript
```

Expected diagnostic:

```text
src/main.ts:3:13: error [breaking-signature] ... [old: ...; new: ...]
```

## Container demo

```bash
podman build -f examples/lsp-typescript/Containerfile -t patchmap-lsp-typescript .
podman run --rm patchmap-lsp-typescript
```

The default command runs the breaking source pair. To verify a compatible
candidate:

```bash
podman run --rm patchmap-lsp-typescript lint \
  --profile typescript \
  --module example-lib \
  --from-source vendor/lib \
  --to-source .candidate-safe/lib \
  .
```
