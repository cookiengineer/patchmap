# Python example

This project is a minimal Python requirements file with one direct dependency:

```text
requests==2.31.0
```

It demonstrates the Python adapter:

- patchmap detects `requirements.txt`;
- it runs `cyclonedx-py requirements` against the file;
- no Python manifest modification and no implicit install are required.

## Local demo

Requires Python 3.9+ and `cyclonedx-bom`:

```bash
python3 -m pip install cyclonedx-bom==9.0.2
```

From the repository root:

```bash
go run ./cmd/patchmap sbom --generator python --output /tmp/python-bom.json ./examples/python
```

Expected dependency component:

```text
pkg:pypi/requests@2.31.0
```

## Container demo

Build from the repository root:

```bash
podman build -f examples/python/Containerfile -t patchmap-python .
podman run --rm patchmap-python
```

The container preinstalls the pinned `cyclonedx-bom` package and prints the
generated CycloneDX JSON to stdout.

## Notes

- For Poetry/Pipenv projects, the adapter uses `poetry.lock` or `Pipfile.lock`.
- For virtualenv projects, the adapter discovers `.venv`/`venv` and asks
  `cyclonedx-py environment` to inspect that interpreter.
- This example demonstrates SBOM acquisition. Python API and usage analysis is
  still handled by the future LSP integration.

### LSP in the container

The image includes `pyright-langserver`:

```bash
podman run --rm patchmap-python lsp profiles
podman run --rm patchmap-python lsp symbols --profile python .
```
