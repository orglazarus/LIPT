#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu
cd "$(dirname "$0")"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the extracted Android NDK}"
host=$(uname -s | tr '[:upper:]' '[:lower:]')
tool="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host-x86_64/bin"
target=aarch64-linux-android
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/build/rust}"
export CC_aarch64_linux_android="$tool/aarch64-linux-android30-clang"
export CXX_aarch64_linux_android="$tool/aarch64-linux-android30-clang++"
export AR_aarch64_linux_android="$tool/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
cargo rustc --manifest-path ../lipt-rust/Cargo.toml --locked --release --features large-h2-window --lib --target "$target" --crate-type staticlib
dst=app/src/main/jniLibs/arm64-v8a
mkdir -p "$dst"
"$CC_aarch64_linux_android" -O2 -Wall -Werror -fPIC -shared app/src/main/cpp/bridge.c \
  "$CARGO_TARGET_DIR/$target/release/liblipt.a" -ldl -lm -llog -Wl,--no-undefined,-z,max-page-size=16384,-z,relro,-z,now,--exclude-libs,ALL -o "$dst/liblipt_mobile.so"
"$tool/llvm-strip" --strip-unneeded "$dst/liblipt_mobile.so"
