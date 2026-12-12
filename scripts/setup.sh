#!/usr/bin/env bash
# One-time setup, no root needed:
#   1. creates a virtual environment in .venv
#   2. installs pq-sacp with the report and dev extras
#   3. builds the pinned liboqs into .deps/oqs
#   4. checks that all ten suites load
#
#   scripts/setup.sh                    # uses python3
#   PYTHON=python3.12 scripts/setup.sh  # choose the interpreter
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"

command -v "$PYTHON" >/dev/null || { echo "error: $PYTHON not found" >&2; exit 1; }
if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  echo "error: Python 3.11 or newer is required; $PYTHON is $("$PYTHON" -V 2>&1)." >&2
  echo "Try PYTHON=python3.12 scripts/setup.sh, 'module load python/3.12' on a cluster," >&2
  echo "or see 'Python too old' in RUNNING.md." >&2
  exit 1
fi

if [[ ! -x .venv/bin/python ]]; then
  echo "[1/4] creating .venv with $("$PYTHON" -V 2>&1)"
  "$PYTHON" -m venv .venv
else
  echo "[1/4] using existing .venv ($(.venv/bin/python -V 2>&1))"
fi
VPY="$ROOT/.venv/bin/python"

echo "[2/4] installing pq-sacp and dependencies"
"$VPY" -m pip install -q --upgrade pip
"$VPY" -m pip install -q -e ".[report,dev]"

echo "[3/4] building liboqs (about a minute)"
PYTHON="$VPY" PATH="$ROOT/.venv/bin:$PATH" scripts/build_liboqs.sh

echo "[4/4] checking the suites"
"$VPY" - <<'EOF'
from pqsacp import SUITES, oqs
print(f"  {len(SUITES)} suites: {' '.join(SUITES)}")
print(f"  liboqs: {oqs.library_path()}")
if len(SUITES) < 10:
    raise SystemExit("error: expected 10 suites; liboqs did not load")
EOF

cat <<'EOF'

Setup complete. Next:
  source .venv/bin/activate
  make test-fast        # about 30 seconds
  make smoke            # every experiment at tiny sizes, about 3 minutes
EOF
