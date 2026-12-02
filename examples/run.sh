#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${PATCHMAP_BIN:-$ROOT/bin/patchmap}"

if [[ ! -x "$BIN" ]]; then
	(cd "$ROOT" && make build)
fi

CACHE_ARGS=()
if [[ -n "${PATCHMAP_CACHE:-}" ]]; then
	CACHE_ARGS=(--cache-dir "$PATCHMAP_CACHE")
fi

for example in breaking-api safe-upgrade security-fix security-symbol; do
	echo
	echo "=== ${example} ==="
	"$BIN" scan "${CACHE_ARGS[@]}" "$ROOT/examples/${example}"
done
