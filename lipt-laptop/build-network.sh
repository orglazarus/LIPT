#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu
export MACOSX_DEPLOYMENT_TARGET=15.0
signer=${LIPT_SIGN_IDENTITY:--}
cd "$(dirname "$0")"
app=${LIPT_APP_BUNDLE:-dist/LIPT.app}
res="$app/Contents/Resources"
clang -Wall -Werror -O2 -framework CoreFoundation -framework SystemConfiguration mac/priv.c mac/dns.c mac/doh.c mac/guard.c mac/split.c mac/service.c -framework Security -lcurl -o "$res/lipt-network"
codesign --force --options runtime --sign "$signer" --identifier local.lipt.network "$res/lipt-network"
clang -Wall -Werror -O2 mac/session.c -o "$res/lipt-session"
codesign --force --options runtime --sign "$signer" --identifier local.lipt.session "$res/lipt-session"
codesign --force --options runtime --sign "$signer" "$app"
codesign --verify --deep --strict "$app"
