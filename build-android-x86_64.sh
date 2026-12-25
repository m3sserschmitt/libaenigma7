#!/bin/bash

# SPDX-License-Identifier: MIT
# Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

set -Eeuo pipefail

SCRIPT_PATH=$(dirname "$(realpath "$0")")
ANDROID_ABI="x86_64"
BUILD_DIR="$SCRIPT_PATH/build-android-$ANDROID_ABI"
CPU_CORES=$(nproc)

$SCRIPT_PATH/configure-android-x86_64.sh
cd "$BUILD_DIR"
make clean
make -j"$CPU_CORES"
