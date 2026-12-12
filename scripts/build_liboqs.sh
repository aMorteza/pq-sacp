#!/usr/bin/env bash
# Build the pinned liboqs commit into .deps/oqs (no root needed).
# Provides HQC, SLH-DSA and FN-DSA (Falcon) for suites HQ, SLH, SLHf and FN.
#
#   bash scripts/build_liboqs.sh            # build once (skips if already built)
#   bash scripts/build_liboqs.sh --force    # rebuild
#
# Needs git and a C compiler (gcc or clang). cmake and ninja are installed
# into the active Python environment with pip if they are not on PATH.
set -euo pipefail

LIBOQS_REPO="https://github.com/open-quantum-safe/liboqs.git"
# liboqs 0.18.0-dev with HQC v5.1.0 (the version the paper's numbers use)
LIBOQS_COMMIT="43f2367590aa50d3b21737a3f294e085f9cb66cb"
ALGS="KEM_hqc_1;KEM_hqc_3;KEM_ml_kem_768;SIG_falcon_512;SIG_falcon_padded_512;SIG_slh_dsa_pure_sha2_128s;SIG_slh_dsa_pure_sha2_128f;SIG_slh_dsa_pure_sha2_192s;SIG_slh_dsa_pure_sha2_192f"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/.deps/liboqs"
PREFIX="$ROOT/.deps/oqs"
PY="${PYTHON:-python3}"

if [[ "${1:-}" != "--force" && -f "$PREFIX/COMMIT" && "$(cat "$PREFIX/COMMIT")" == "$LIBOQS_COMMIT" ]]; then
  echo "liboqs ${LIBOQS_COMMIT:0:12} already built in $PREFIX (use --force to rebuild)"
  exit 0
fi

command -v git >/dev/null || { echo "error: git is required" >&2; exit 1; }
command -v cc >/dev/null || command -v gcc >/dev/null || command -v clang >/dev/null \
  || { echo "error: a C compiler (gcc or clang) is required" >&2; exit 1; }
if ! command -v cmake >/dev/null || ! command -v ninja >/dev/null; then
  echo "cmake/ninja not found on PATH: installing them with pip into $("$PY" -c 'import sys; print(sys.prefix)')"
  "$PY" -m pip install -q cmake ninja
  PYBIN="$("$PY" -c 'import sysconfig; print(sysconfig.get_path("scripts"))')"
  export PATH="$PYBIN:$PATH"
fi

rm -rf "$SRC" "$PREFIX"
mkdir -p "$SRC"
git -C "$SRC" init -q
git -C "$SRC" remote add origin "$LIBOQS_REPO"
git -C "$SRC" fetch -q --depth 1 origin "$LIBOQS_COMMIT"
git -C "$SRC" checkout -q FETCH_HEAD

cmake -S "$SRC" -B "$SRC/build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_MINIMAL_BUILD="$ALGS" \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DCMAKE_INSTALL_LIBDIR=lib >/dev/null
ninja -C "$SRC/build" install >/dev/null
echo "$LIBOQS_COMMIT" > "$PREFIX/COMMIT"
echo "liboqs ${LIBOQS_COMMIT:0:12} built: $(ls "$PREFIX"/lib/liboqs.* | head -1)"
