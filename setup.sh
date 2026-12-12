#!/usr/bin/env bash
# One-time setup, no root needed:
#   1. finds Python 3.12+ and creates a virtual environment in .venv
#   2. installs the pinned packages (requirements.txt) and pq-sacp
#   3. builds the pinned liboqs into .deps/oqs
#   4. checks that all ten suites load
#
#   bash scripts/setup.sh                       # finds Python 3.12+ itself
#   PYTHON=/path/to/python3.12 bash scripts/setup.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ok_python() { [[ -n "$1" ]] && "$1" -c 'import sys; sys.exit(sys.version_info < (3, 12))' 2>/dev/null; }

if [[ -z "${PYTHON:-}" ]]; then
  UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
  for cand in python3.13 python3.12 python3 \
              "$([[ -x "$UV" ]] && "$UV" python find '>=3.12' 2>/dev/null || true)"; do
    if ok_python "$cand"; then PYTHON="$cand"; break; fi
  done
fi
if ! ok_python "${PYTHON:-}"; then
  cat >&2 <<EOF
error: Python 3.12 or newer is required (found: $(python3 -V 2>&1)).
Install one without root, then rerun this script:
  python3 -m pip install --user uv      # or: curl -LsSf https://astral.sh/uv/install.sh | sh
  ~/.local/bin/uv python install 3.12
  bash scripts/setup.sh
On a cluster, 'module load python/3.12' also works.
EOF
  exit 1
fi

if [[ "$(uname -s)" == Linux ]]; then
  GLIBC="$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+$' || true)"
  if [[ -n "$GLIBC" ]] && ! awk -v v="$GLIBC" 'BEGIN { split(v, a, "."); exit !(a[1] > 2 || (a[1] == 2 && a[2] >= 28)) }'; then
    echo "error: glibc $GLIBC is too old; the cryptography wheels need 2.28 or newer (RHEL/Rocky 8+, Ubuntu 20.04+)." >&2
    echo "Use a newer machine, or a container (see 'glibc too old' in RUNNING.md)." >&2
    exit 1
  fi
fi

if [[ -x .venv/bin/python ]] && ! ok_python .venv/bin/python; then
  echo "[1/4] removing old .venv ($(.venv/bin/python -V 2>&1) is too old)"
  rm -rf .venv
fi
if [[ ! -x .venv/bin/python ]]; then
  echo "[1/4] creating .venv with $("$PYTHON" -V 2>&1) ($PYTHON)"
  "$PYTHON" -m venv .venv
else
  echo "[1/4] using existing .venv ($(.venv/bin/python -V 2>&1))"
fi
VPY="$ROOT/.venv/bin/python"

echo "[2/4] installing the pinned packages (requirements.txt) and pq-sacp"
"$VPY" -m pip install -q --upgrade pip
"$VPY" -m pip install -q -r requirements.txt
"$VPY" -m pip install -q --no-deps -e . 2>/dev/null || "$VPY" -m pip install --no-deps -e .

echo "[3/4] building liboqs (about a minute)"
PYTHON="$VPY" PATH="$ROOT/.venv/bin:$PATH" bash scripts/build_liboqs.sh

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
