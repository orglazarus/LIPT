# Building LIPT

[Русский](BUILD.md) · English · [العربية](BUILD.ar.md) · [简体中文](BUILD.zh-CN.md)

Run the commands from the source root. The release used Rust 1.100.1 with the supplied Cargo.lock. Native cryptography also requires a C/C++ toolchain and CMake.

## Linux x86_64

```sh
cargo build --release --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 lipt-pool/package.py lipt-rust/target/release/lipt LIPT-server.tar.gz
```

The release includes a static Rust core for x86_64-unknown-linux-musl. The bundled forwarding process uses the host glibc. Debian networking package hashes are pinned in `lipt-pool/vendor.py`. The server archive includes their licences.

## macOS arm64

Install Swift, clang, codesign and pkgbuild from the Apple developer tools. From the source root run the following command.

```sh
sh lipt-laptop/build-mac.sh "$PWD/artifacts-mac"
```

Set `LIPT_SIGN_IDENTITY` and `LIPT_INSTALLER_IDENTITY` to use your own signing identities. An empty installer identity leaves the PKG without a Developer ID Installer signature. Rebuild the operator helper after editing it with `swiftc -O -parse-as-library lipt-laptop/mac/Vault.swift -o lipt-laptop/dist/operator/lipt-device-vault`.

## Android arm64

Install JDK 17+, Android SDK 36, NDK r27d, Gradle 8.13 and the aarch64-linux-android Rust target. Set `ANDROID_NDK_HOME` and `ANDROID_HOME`.

```sh
rustup target add aarch64-linux-android
sh lipt-android/build-native.sh
gradle -p lipt-android :app:assembleRelease
```

Gradle produces an unsigned APK. Use zipalign and apksigner from Android Build Tools to align, sign with your own key and verify the result. Publisher private keys are kept outside the source tree.

## Tests

```sh
cargo test --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 -m venv .venv
. .venv/bin/activate
pip install -r lipt/requirements.txt
python lipt-pool/tests/administration.py
python lipt-pool/tests/isolation.py "$PWD/lipt-rust/target/release/lipt"
python lipt-rust/lab/qualify.py --binary "$PWD/lipt-rust/target/release/lipt" --json interop.json
```

Interoperability tests require a crypto stack supported by the Python reference. Field measurements and hardware are documented separately. Local tests run without personal keys, accounts or a VPS.
