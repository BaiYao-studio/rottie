#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
for interpreter in python3 python; do
  if command -v "$interpreter" >/dev/null 2>&1 &&
     "$interpreter" -I -S -X utf8 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    exec "$interpreter" -I -S -X utf8 "$root/guardrails/cli.py" uninstall "$@"
  fi
done
echo "Rottie requires Python 3.10+ on PATH." >&2
exit 2
