# بناء LIPT

[Русский](BUILD.md) · [English](BUILD.en.md) · العربية · [简体中文](BUILD.zh-CN.md)

نفّذ الأوامر من جذر شجرة المصدر. بُني هذا الإصدار باستخدام Rust 1.100.1 وملف Cargo.lock المرفق. وتحتاج مكتبات التشفير الأصلية إلى أدوات C/C++ وCMake.

## Linux x86_64

```sh
cargo build --release --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 lipt-pool/package.py lipt-rust/target/release/lipt LIPT-server.tar.gz
```

يحتوي الإصدار على نواة Rust مبنية بالربط الساكن لهدف x86_64-unknown-linux-musl. وتستخدم عملية التمرير المرفقة glibc من النظام المضيف. قيم تجزئة حزم شبكة Debian مثبّتة في `lipt-pool/vendor.py` وتراخيصها ضمن أرشيف الخادم.

## macOS arm64

ثبّت Swift وclang وcodesign وpkgbuild من أدوات مطوري Apple. نفّذ الأمر التالي من جذر المصدر.

```sh
sh lipt-laptop/build-mac.sh "$PWD/artifacts-mac"
```

لاستخدام توقيعك اضبط `LIPT_SIGN_IDENTITY` و`LIPT_INSTALLER_IDENTITY`. إذا تُركت هوية المثبّت فارغة فلن تحمل الحزمة توقيع Developer ID Installer. بعد تعديل أداة المشغّل أعد بناءها بالأمر `swiftc -O -parse-as-library lipt-laptop/mac/Vault.swift -o lipt-laptop/dist/operator/lipt-device-vault`.

## Android arm64

يلزم JDK 17 أو أحدث وAndroid SDK 36 وNDK r27d وGradle 8.13 وهدف Rust ‏aarch64-linux-android. اضبط `ANDROID_NDK_HOME` و`ANDROID_HOME`.

```sh
rustup target add aarch64-linux-android
sh lipt-android/build-native.sh
gradle -p lipt-android :app:assembleRelease
```

ينتج Gradle ملف APK غير موقّع. استخدم zipalign وapksigner من أدوات بناء Android للمحاذاة والتوقيع بمفتاحك والتحقق من النتيجة. تُحفظ مفاتيح الناشر الخاصة خارج شجرة المصدر.

## الاختبارات

```sh
cargo test --locked --features large-h2-window --manifest-path lipt-rust/Cargo.toml
python3 -m venv .venv
. .venv/bin/activate
pip install -r lipt/requirements.txt
python lipt-pool/tests/administration.py
python lipt-pool/tests/isolation.py "$PWD/lipt-rust/target/release/lipt"
python lipt-rust/lab/qualify.py --binary "$PWD/lipt-rust/target/release/lipt" --json interop.json
```

تتطلب اختبارات التشغيل البيني مكتبات تشفير تدعمها النسخة المرجعية المكتوبة بلغة Python. توثَّق الأجهزة والقياسات الميدانية بشكل منفصل. يمكن إجراء الاختبارات المحلية دون مفاتيح شخصية أو حسابات أو VPS.
