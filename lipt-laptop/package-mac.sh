#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Strip archive-only build host metadata before applying any installer signature.
set -eu
input=$1
output=$2
case "$input:$output" in /*:/*) ;; *) echo "Absolute package paths required" >&2; exit 1 ;; esac
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cd "$stage"
xar -xf "$input"

# Index and payload must agree about the files installed. AppleDouble entries
# record host extended attributes and are not part of this application.
for member in Payload Scripts; do
    mkdir "$member.root"
    bsdtar -xpf "$member" --no-mac-metadata --no-xattrs --no-same-owner \
        --exclude '._*' -C "$member.root"
    TZ=UTC find "$member.root" -exec touch -h -t 200001010000.00 {} +
    COPYFILE_DISABLE=1 bsdtar --no-mac-metadata --format odc --uid 0 --gid 0 \
        -cf "$member.cpio" -C "$member.root" .
    gzip -n -c "$member.cpio" > "$member"
done
lsbom Bom > original.list
awk -F '\t' '$1 !~ /(^|\/)\._[^\/]*$/' original.list > public.list
mkbom -i public.list Bom.clean
mv Bom.clean Bom

# Distribution mode omits XAR owner names, uid/gid, times and extended attributes.
xar --distribution --compression none -cf public.pkg Bom PackageInfo Payload Scripts
if [ -n "${LIPT_INSTALLER_IDENTITY:-}" ]; then
    productsign --sign "$LIPT_INSTALLER_IDENTITY" public.pkg "$output"
else
    mv public.pkg "$output"
fi
