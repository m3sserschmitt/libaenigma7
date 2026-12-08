#!/bin/bash
# Build and run the test suite. Pass --sanitize to build with ASan/UBSan.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/build"
SANITIZERS=OFF

if [[ "${1:-}" == "--sanitize" ]]; then
    BUILD_DIR="$ROOT/build-sanitize"
    SANITIZERS=ON
fi

cmake -S "$ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Debug -DAENIGMA_ENABLE_SANITIZERS="$SANITIZERS"
cmake --build "$BUILD_DIR" -j"$(nproc)"
ctest --test-dir "$BUILD_DIR" --output-on-failure
