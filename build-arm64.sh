#!/bin/bash

# SPDX-License-Identifier: MIT
# Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

set -Eeuo pipefail

SCRIPT_PATH=$(dirname "$(realpath "$0")")
BUILD_DIR="$SCRIPT_PATH/build-arm64"
CPU_CORES=$(nproc)

$SCRIPT_PATH/configure-arm64.sh
cd "$BUILD_DIR"
make clean
make -j"$CPU_CORES"
