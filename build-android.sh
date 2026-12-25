#!/bin/bash

# SPDX-License-Identifier: MIT
# Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

set -Eeuo pipefail

SCRIPT_PATH=$(dirname "$(realpath "$0")")

$SCRIPT_PATH/configure-android-arm.sh
$SCRIPT_PATH/build-android-arm.sh

$SCRIPT_PATH/configure-android-arm64.sh
$SCRIPT_PATH/build-android-arm64.sh

$SCRIPT_PATH/configure-android-x86.sh
$SCRIPT_PATH/build-android-x86.sh

$SCRIPT_PATH/configure-android-x86_64.sh
$SCRIPT_PATH/build-android-x86_64.sh
