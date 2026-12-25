#!/bin/bash

# SPDX-License-Identifier: MIT
# Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

set -Eeuo pipefail

SCRIPT_PATH=$(dirname "$(realpath "$0")")
OPENSSL_SOURCE="$SCRIPT_PATH/openssl"
OPENSSL_URL="https://github.com/openssl/openssl.git"
OPENSSL_BRANCH="openssl-3.5"
OPENSSL_TAG="openssl-3.5.8"
OPENSSL_ANDROID="$SCRIPT_PATH/openssl-android"
ANDROID_API="26"
CPU_CORES=$(nproc)

if [ ! -d "$OPENSSL_SOURCE" ]; then
    git clone --branch "$OPENSSL_BRANCH" --single-branch "$OPENSSL_URL" "$OPENSSL_SOURCE"
fi

cd "$OPENSSL_SOURCE"
git fetch --tags
git checkout "tags/$OPENSSL_TAG"

mkdir -p "$OPENSSL_ANDROID/armeabi-v7a"
./Configure android-arm -D__ANDROID_API__=$ANDROID_API --prefix=$OPENSSL_ANDROID/armeabi-v7a no-ssl shared no-tests
make clean
make -j"$CPU_CORES"
make install_sw

mkdir -p "$OPENSSL_ANDROID/arm64-v8a"
./Configure android-arm64 -D__ANDROID_API__=$ANDROID_API --prefix=$OPENSSL_ANDROID/arm64-v8a no-ssl shared no-tests
make clean
make -j"$CPU_CORES"
make install_sw

mkdir -p "$OPENSSL_ANDROID/x86"
./Configure android-x86 -D__ANDROID_API__=$ANDROID_API --prefix=$OPENSSL_ANDROID/x86 no-ssl shared no-tests
make clean
make -j"$CPU_CORES"
make install_sw

mkdir -p "$OPENSSL_ANDROID/x86_64"
./Configure android-x86_64 -D__ANDROID_API__=$ANDROID_API --prefix=$OPENSSL_ANDROID/x86_64 no-ssl shared no-tests
make clean
make -j"$CPU_CORES"
make install_sw
