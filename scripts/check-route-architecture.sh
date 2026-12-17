#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if grep -R -nE --include='*.rs' 'current_route_(canonical_)?path[[:space:]]*\(' route/src; then
  echo "shared code must not dispatch on route identity" >&2
  exit 1
fi
# The `creds` key and every key under `creds/` are in the secret namespace
# too, whichever store call reads them.
if grep -R -lE --include='*.rs' 'store_get_secret|secret_key|load_secret|"secrets"|"creds[/"]' route/files >/dev/null; then
  echo "route files must not access secret storage directly or name creds keys" >&2
  exit 1
fi
echo "route architecture check passed"
