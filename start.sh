#!/usr/bin/env bash
# Sentinel-X local launcher — creates .venv if missing, installs editable package, runs TUI by default.
#
# Run from the Sentinel-X folder (current directory must contain this file):
#   chmod +x start.sh    # first time only, if needed
#   ./start.sh           # correct — "." means "this folder"
# "start.sh" alone fails: your shell only finds commands in PATH, not the current directory.
# Full path also works, e.g.: /Users/you/Documents/Sentinel-X/start.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "error: '$PYTHON' not found. Install Python 3.11+ or set PYTHON=/path/to/python3.11" >&2
  exit 1
fi

if [[ ! -d .venv ]]; then
  echo "Creating virtualenv .venv …"
  "$PYTHON" -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

pip install -q -e .

if [[ $# -eq 0 ]]; then
  exec sentinel-x tui
fi
exec sentinel-x "$@"
