# LIPT Pool

[Русский](README.md) · [English](README.en.md) · العربية · [简体中文](README.zh-CN.md)

يخدم منفذ TCP واحد عدة أجهزة عبر LIPT/H2. ولكل جهاز مفتاح مستقل بطول 256 بت وجلسة ومساحة أسماء شبكية في Linux. يمكن لعميلين استخدام العنوان الداخلي نفسه. يؤدي إلغاء المفتاح إلى إنهاء جلسة الجهاز ومنع إعادة اتصاله. يجري الإصدار والإلغاء أثناء تشغيل البوابة.

## التثبيت

يحتاج الخادم إلى Linux x86_64 وglibc ≥ 2.38 وGLib ≥ 2.76 وlibseccomp ≥ 2.3 وsystemd مع `systemd-creds` وPython ≥ 3.9 وiproute2 وnftables وTUN/TAP ودعم مساحات أسماء الشبكة ومنفذ TCP وارد يمكن الوصول إليه. ويحتاج المشغّل إلى حاسوب arm64 مع Keychain وPython وحزمة `cryptography==50.0.2`. يحتوي أرشيف الخادم على نواة Rust وتبعيات slirp، ويحتوي ZIP المشغّل على أداة الإصدار ومساعد Keychain ومصدره بلغة Swift.

1. تحقّق من الملفات باستخدام نسخة موثوقة من `SHA256SUMS` عبر `shasum -a 256 -c SHA256SUMS`. فكّ ZIP على حاسوب المشغّل. انسخ `install-server.py` وأرشيف الخادم بعد التحقق منهما إلى مجلد دخول مسؤول VPS. عيّن `SERVER_ARCHIVE` لاسم الأرشيف و`SERVER_SHA256` لقيمة التجزئة الموثوقة على الحاسوب. نفّذ الأوامر من مجلد ZIP المستخرج. اضبط اسم SSH المستعار `vpn-admin` لمسؤول لديه صلاحيات root مع مفتاح مضيف متحقَّق منه ووكيل SSH. أدخل عنوان VPS واسم DNS الذي تملكه.

في الأوامر التالية يجب أن تشغّل جلسة SSH المسماة `vpn-admin` المثبّت و`admin.py` بالمعرّف UID 0. إذا استُخدم حساب sudo فيجب إعداد رفع الصلاحيات غير التفاعلي للأمر المطلوب مسبقاً. يقرأ المثبّت الواصف من الإدخال القياسي.

2. أنشئ المجموعة مرة واحدة. ينشئ المثال ثمانية مفاتيح مستقلة. أرسل واصف الخادم عبر SSH. يبقى مفتاح توقيع الملفات الخاص في Keychain لدى المشغّل.

```sh
python3 lipt-pool/poolctl.py create office "$VPS_IPV4" 24674 "$VPN_DNS_NAME" --capacity 8
python3 lipt-pool/poolctl.py server office |
  ssh -T -o StrictHostKeyChecking=yes vpn-admin python3 ./install-server.py \
    --archive "$SERVER_ARCHIVE" --sha256 "$SERVER_SHA256" --pool office --port 24674
ssh vpn-admin 'systemctl is-active lipt-pool-office && systemctl is-enabled lipt-pool-office'
```

يفحص المثبّت SHA-256 ويفك الإصدار في مجلد جديد، ويتحقق من تبعيات Linux ويُفعّل الخدمة عند الإقلاع ويفحص شهادة TLS المثبّتة واستجابة HTTP/2 محلياً. تحتفظ إعادة التثبيت بالأرشيف والواصف نفسيهما بالتسجيلات. استخدم `--check` لفحص أولي للأرشيف.

3. امنح الوصول لكل جهاز. يعيد كل أمر معرّفاً عاماً باسم `key_id`. استخدم المعرّف الموافق في الخطوة التالية.

```sh
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py grant office --device phone'
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py grant office --device laptop'
```

4. صدّر مفتاح التسجيل العام من عميل الهاتف. تحقّق من أنه يخصّ الجهاز المقصود، ثم أصدر الملف وانقله إلى الهاتف واستورده في LIPT.

```sh
python3 lipt-pool/poolctl.py client office "$PHONE_KEY_ID" \
  --android-key phone.der --out phone.liptmobile
```

للتسجيل الأول على حاسوب المشغّل الذي ثُبّت عليه LIPT شغّل `python3 lipt-pool/poolctl.py client office "$LAPTOP_KEY_ID" --mac-keychain`. سيطلب macOS الإذن للوصول إلى Keychain. يُرفض الإنشاء إذا كان هناك تسجيل شخصي. لحاسوب آخر جديد مرّر الواصف مباشرة عبر قناة موثّقة إلى الأداة المساعدة عليه. يفترض المثال فكّ ZIP في مجلد دخول مستخدم SSH وإمكانية الوصول إلى Keychain.

```sh
python3 lipt-pool/poolctl.py client office "$LAPTOP_KEY_ID" |
  ssh -T -o StrictHostKeyChecking=yes enrolled-laptop './lipt-laptop/dist/operator/lipt-device-vault create client'
```

## الإلغاء والتشغيل

```sh
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py revoke office --device phone'
ssh vpn-admin 'python3 /opt/lipt-pool/admin.py status office'
```

تصبح حالة الهاتف `retired`. يمكن تكرار الأمر بأمان. لاستبدال جهاز استخدم خانة شاغرة واسماً جديداً. تعيد البوابة قراءة قائمة السماح كل 100 مللي ثانية. يؤدي خطأ القراءة أو التحليل إلى إغلاق الوصول للمجموعة بأكملها. استخدم `admin.py` لتسلسل العمليات المتزامنة واستبدال الحالة بشكل ذري.

اختر من خانة واحدة إلى 16 خانة عند الإنشاء. تحجز كل خانة، بما فيها الشاغرة، واجهة وعمليات تمرير. تُستهلك الخانة المُلغاة نهائياً في هذه المجموعة. صلاحية الملف الموقّع الأولي 90 يوماً وصلاحية شهادة TLS المثبّتة 95 يوماً. أنشئ مجموعة جديدة قبل انتهاء المدة أو نفاد الخانات. تدوير المجموعة تلقائياً وترحيل التسجيل الحالي للحاسوب ميزتان مستقبليتان.

عند الإقلاع يشغّل systemd الخدمة المفعّلة باستخدام `startup.cred` المشفّر بمفتاح المضيف. يستطيع مسؤول VPS الوصول إلى مفاتيح الخادم. بعد استعادة نسخة احتياطية استرجع أحدث قائمة إلغاء قبل فتح المنفذ، فقد تعيد لقطة قديمة تفعيل مفتاح مُلغى. يتيح توقيع الناشر التحقق المستقل من سلامة الملفات عند التوزيع العام.

## مقارنة بالبروتوكولات الأخرى

| الوضع | النقل | إدارة الأجهزة |
|---|---|---|
| LIPT Pool RC2 | ‏TLS 1.3 وHTTP/2 عبر TCP | سر مستقل لكل جهاز وإثبات مرتبط بجلسة TLS. الإلغاء ينهي الجلسة ويمنع إعادة الاتصال. |
| WireGuard | UDP | يعرّف المفتاح العام الطرف ويربطه AllowedIPs ببادئات IP. يُزال الطرف من الواجهة العاملة لإلغاء وصوله. [دليل wg](https://git.zx2c4.com/wireguard-tools/tree/src/man/wg.8) |
| AmneziaWG | UDP | يحتفظ بنموذج أطراف WireGuard ويضيف معلمات لتغيير شكل الحركة في الشبكات التي تسمح بـUDP. [وثائق AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) |
| OpenVPN بوضع TLS والشهادات | UDP أو TCP | لكل جهاز شهادة. تُستخدم قائمة CRL عند التحقق من الشهادة. ينهي أمر الإدارة `kill` الاتصال القائم. [الدليل](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html) · [واجهة الإدارة](https://openvpn.net/community-docs/management-interface/) |

اختُبر الإلغاء الانتقائي على جهازين. [اختبار RC1 الميداني](FIELD.ar.md). تتضمن وثائق إصدار GitHub رسوم سرعة RC2 وزمن الاستجابة.
