#!/bin/bash

# SPDX-License-Identifier: MIT
# Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

SCRIPT_PATH=$(dirname "$(realpath "$0")")
BUILD_DIR="$SCRIPT_PATH/build"

cmake -S "$SCRIPT_PATH" \
    -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release

