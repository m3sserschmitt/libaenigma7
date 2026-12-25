#!/bin/bash

# SPDX-License-Identifier: MIT
# Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

# Build and run the test suite. Pass --sanitize to build with ASan/UBSan, or --tsan to build with
# ThreadSanitizer (the two cannot be combined).
# Set LIBAENIGMA_TEST_REQUIRE_KEYRING=1 to fail, instead of skip, tests that need a kernel keyring.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/build"
SANITIZERS=OFF
TSAN=OFF

case "${1:-}" in
    --sanitize)
        BUILD_DIR="$ROOT/build-sanitize"
        SANITIZERS=ON
        ;;
    --tsan)
        BUILD_DIR="$ROOT/build-tsan"
        TSAN=ON
        ;;
esac

cmake -S "$ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Debug -DLIBAENIGMA_ENABLE_SANITIZERS="$SANITIZERS" -DLIBAENIGMA_ENABLE_TSAN="$TSAN"
cmake --build "$BUILD_DIR" -j"$(nproc)"
ctest --test-dir "$BUILD_DIR" --output-on-failure
