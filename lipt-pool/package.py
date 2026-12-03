# SPDX-License-Identifier: MPL-2.0
"""Bundle the Linux release from a tested Rust binary and the repository's slirp distribution."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import tarfile
import zipfile

here=Path(__file__).resolve().parent
VENDOR_ELF = {
    "pkg/usr/bin/slirp4netns": "7a394ece110619d2c9ffe0280f0262d25f98cb11709873b99c0b5c175123b939",
    "pkg/usr/lib/x86_64-linux-gnu/libslirp.so.0.4.0": "5addf89195c8125189c122a0c93d2850af8737538ef82ac766855d9eb743f872",
}
def bundle(binary,output):
    with output.open("wb") as file, gzip.GzipFile(filename="",fileobj=file,mode="wb",mtime=0) as zipped, tarfile.open(fileobj=zipped,mode="w") as archive:
        for path,name in [(binary,"lipt"),(here/"admin.py","admin.py"),(here/"runner.py","runner.py"),(here.parent/"lipt-laptop/server/gateway.py","gateway.py")]:
            raw=path.read_bytes(); item=tarfile.TarInfo(name);item.mode=0o755 if name=="lipt" else 0o644;item.size=len(raw)
            archive.addfile(item,io.BytesIO(raw))
        with tarfile.open(here.parent/"lipt-laptop/dist/lipt-slirp-linux-amd64.tar.gz") as deps:
            for name,expected in VENDOR_ELF.items():
                member=deps.getmember(name)
                if not member.isfile() or hashlib.sha256(deps.extractfile(member).read()).hexdigest()!=expected:
                    raise ValueError(f"{name}: wrong vendor binary; rebuild using vendor.py")
            for item in deps:
                archive.addfile(item,deps.extractfile(item) if item.isfile() else None)
        for source, destination in (
            ("LICENSE", "pkg/usr/share/doc/LIPT-MPL-2.0.txt"),
            ("third-party/slirp4netns/COPYING", "pkg/usr/share/doc/slirp4netns/COPYING"),
        ):
            payload = (here.parent / source).read_bytes()
            entry = tarfile.TarInfo(destination)
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("binary",type=Path);parser.add_argument("output",type=Path)
    parser.add_argument("--operator-zip",type=Path)
    args=parser.parse_args();bundle(args.binary,args.output)
    if args.operator_zip:
        paths = ["LICENSE", "lipt-pool/poolctl.py", "lipt-pool/install-server.py",
                 "lipt-laptop/server/provision.py", "lipt-laptop/server/chain_profile.py",
                 "lipt-laptop/mac/Vault.swift", "lipt-laptop/dist/operator/lipt-device-vault",
                 "lipt-android/seal.py"]
        paths.extend(f"lipt-pool/{stem}{locale}.md" for stem in ("README", "FIELD")
                     for locale in ("", ".en", ".ar", ".zh-CN"))
        with zipfile.ZipFile(args.operator_zip, "w") as archive:
            for name in paths:
                path = here.parent/name
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = (0o100755 if path.name == "lipt-device-vault" else 0o100644) << 16
                archive.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
