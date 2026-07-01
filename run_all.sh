#!/usr/bin/env bash
# Convenience wrapper: build decoys, run the honeypot + playbooks, analyse.
# Picks the first working Python 3 interpreter. The real logic is in run_all.py.
set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for PY in python python3 py; do
  if command -v "$PY" >/dev/null 2>&1; then
    exec "$PY" "$DIR/run_all.py" "$@"
  fi
done
echo "no python interpreter found (tried python, python3, py)" >&2
exit 1
