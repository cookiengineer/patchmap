# .NET / NuGet example

This minimal .NET project depends on `Newtonsoft.Json@13.0.3`.

It demonstrates the read-only NuGet manifest adapter:

- the `.csproj` provides the main package identity and direct references;
- `packages.lock.json` provides resolved versions, content hashes, and
  transitive edges;
- no `dotnet` command is executed for SBOM generation.

## Local demo

```bash
go run ./cmd/patchmap sbom --generator nuget --output /tmp/nuget-bom.json ./examples/nuget
```

The main component is `com.example.patchmap-nuget-example@1.0.0` and
`Newtonsoft.Json` is a direct component.

## Scan and limitations

```bash
go run ./cmd/patchmap scan ./examples/nuget
```

NuGet `scan` reports release and vulnerability data. Assembly API diffing is not
implemented because `.nupkg` packages normally contain compiled DLLs rather than
source.

## Container demo

```bash
podman build -f examples/nuget/Containerfile -t patchmap-nuget .
podman run --rm patchmap-nuget
```

The container includes the .NET SDK and `csharp-ls`:

```bash
podman run --rm patchmap-nuget lsp profiles
podman run --rm patchmap-nuget lsp symbols --profile csharp .
```
