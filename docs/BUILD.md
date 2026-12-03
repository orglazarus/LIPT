# Сборка

Русский · [English](BUILD.en.md) · [العربية](BUILD.ar.md) · [简体中文](BUILD.zh-CN.md)

Команды выполняются из корня исходного дерева. Для Cargo требуется Rust с поддержкой проекта (в этом выпуске использован 1.100.1). Cargo.lock входит в поставку. Нативная криптография требует C/C++ toolchain и CMake.

## Linux x86_64

```sh
cargo build --release --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 lipt-pool/package.py lipt-rust/target/release/lipt LIPT-server.tar.gz
```

Официальный артефакт содержит статическое Rust-ядро для x86_64-unknown-linux-musl. Вложенный Linux-процесс перенаправления использует glibc хоста. Хеши сетевых пакетов Debian закреплены в lipt-pool/vendor.py. Лицензии сетевых программ входят в серверный архив.

## macOS arm64

Понадобятся Swift, clang, codesign и pkgbuild из инструментов разработчика Apple. Из каталога исходников выполните:

```sh
sh lipt-laptop/build-mac.sh "$PWD/artifacts-mac"
```

Для своей подписи задайте LIPT_SIGN_IDENTITY и LIPT_INSTALLER_IDENTITY. Пустая идентичность установщика оставляет пакет без подписи Developer ID Installer. Для изменения кода помощника оператора соберите `swiftc -O -parse-as-library lipt-laptop/mac/Vault.swift -o lipt-laptop/dist/operator/lipt-device-vault`.

## Android arm64

Нужны JDK 17+, Android SDK 36, NDK r27d, Gradle 8.13 и Rust target aarch64-linux-android. Задайте ANDROID_NDK_HOME и ANDROID_HOME.

```sh
rustup target add aarch64-linux-android
sh lipt-android/build-native.sh
gradle -p lipt-android :app:assembleRelease
```

Gradle создаёт неподписанный APK. Используйте zipalign и apksigner из Android Build Tools для подписи собственным ключом и проверки. Закрытые ключи издателя в исходники не включены.

## Проверки

```sh
cargo test --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 -m venv .venv
. .venv/bin/activate
pip install -r lipt/requirements.txt
python lipt-pool/tests/administration.py
python lipt-pool/tests/isolation.py "$PWD/lipt-rust/target/release/lipt"
python lipt-rust/lab/qualify.py --binary "$PWD/lipt-rust/target/release/lipt" --json interop.json
```

Для проверки связок требуется поддерживаемый Python-эталоном криптографический стек. Полевые измерения и их аппаратное окружение описаны отдельно. Назначение собственных ключей, аккаунтов или VPS для локальных тестов не требуется.
