# 构建 LIPT

[Русский](BUILD.md) · [English](BUILD.en.md) · [العربية](BUILD.ar.md) · 简体中文

以下命令从源码根目录运行。本版本使用 Rust 1.100.1，并附带 Cargo.lock。原生加密库还需要 C/C++ 工具链和 CMake。

## Linux x86_64

```sh
cargo build --release --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 lipt-pool/package.py lipt-rust/target/release/lipt LIPT-server.tar.gz
```

发行包含为 x86_64-unknown-linux-musl 静态链接的 Rust 核心。随包提供的转发进程使用主机的 glibc。Debian 网络软件包的哈希固定在 `lipt-pool/vendor.py`，许可证包含在服务器压缩包中。

## macOS arm64

安装 Apple 开发者工具中的 Swift、clang、codesign 和 pkgbuild，然后在源码根目录运行以下命令。

```sh
sh lipt-laptop/build-mac.sh "$PWD/artifacts-mac"
```

如需自行签名，设置 `LIPT_SIGN_IDENTITY` 和 `LIPT_INSTALLER_IDENTITY`。安装程序身份留空时，PKG 不含 Developer ID Installer 签名。修改运维辅助程序后，通过 `swiftc -O -parse-as-library lipt-laptop/mac/Vault.swift -o lipt-laptop/dist/operator/lipt-device-vault` 重新构建。

## Android arm64

安装 JDK 17 或更高版本、Android SDK 36、NDK r27d、Gradle 8.13 和 Rust 目标 aarch64-linux-android。设置 `ANDROID_NDK_HOME` 和 `ANDROID_HOME`。

```sh
rustup target add aarch64-linux-android
sh lipt-android/build-native.sh
gradle -p lipt-android :app:assembleRelease
```

Gradle 生成未签名的 APK。使用 Android Build Tools 中的 zipalign 和 apksigner 对齐文件、用自己的密钥签名并验证。发布者私钥保存在源码树外。

## 测试

```sh
cargo test --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 -m venv .venv
. .venv/bin/activate
pip install -r lipt/requirements.txt
python lipt-pool/tests/administration.py
python lipt-pool/tests/isolation.py "$PWD/lipt-rust/target/release/lipt"
python lipt-rust/lab/qualify.py --binary "$PWD/lipt-rust/target/release/lipt" --json interop.json
```

互操作测试需要 Python 参考实现支持的加密库。现场测量及硬件另有说明。本地测试无需提供个人密钥、账户或 VPS。
