# SPDX-License-Identifier: MPL-2.0
"""Rebuild the runtime dependency tarball from two SHA-256-pinned Debian amd64 packages."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path, PurePosixPath
import tarfile

# Verified with the Debian 13 automatic archive key and the signed sid index dated 2026-12-03.
PACKAGES = {
    "slirp4netns_1.3.3-1_amd64.deb": "504eb3d7bb2daac90418f2f5fe38712404a693c388ecaf813bfe87bef06b056b",
    "libslirp0_4.9.7-1_amd64.deb": "0f681317e59fb84aa69bc0246a5b4e5cd4c83ef685657c7a0ce93dc850cfb79e",
}


def data_tar(deb):
    stream = io.BytesIO(deb)
    if stream.read(8) != b"!<arch>\n":
        raise ValueError("invalid Debian archive")
    while header := stream.read(60):
        if len(header) != 60 or header[58:] != b"`\n":
            raise ValueError("invalid Debian member header")
        size = int(header[48:58].strip())
        data = stream.read(size)
        if len(data) != size:
            raise ValueError("truncated Debian archive")
        if header[:16].strip().rstrip(b"/") == b"data.tar.xz":
            return io.BytesIO(data)
        stream.read(size % 2)
    raise ValueError("Debian data.tar.xz missing")


def bundle(directory, output):
    entries = {}
    for name, digest in PACKAGES.items():
        raw = (directory / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"{name}: digest differs from the verified Debian publication")
        with tarfile.open(fileobj=data_tar(raw), mode="r:xz") as src:
            for entry in src:
                path = PurePosixPath(entry.name)
                if path == PurePosixPath("."):
                    continue
                if path.is_absolute() or ".." in path.parts or path.parts[0] != "usr":
                    raise ValueError("unexpected Debian payload path")
                packaged = "pkg/" + str(path)
                item = tarfile.TarInfo(packaged)
                item.type = entry.type
                if entry.isdir():
                    item.mode = 0o755
                elif entry.issym():
                    if path.name != "libslirp.so.0" or entry.linkname != "libslirp.so.0.4.0":
                        raise ValueError("unexpected Debian symlink")
                    item.mode = 0o777
                    item.linkname = entry.linkname
                elif entry.isfile():
                    item.mode = 0o755 if entry.mode & 0o111 else 0o644
                    item.size = entry.size
                else:
                    raise ValueError("unexpected Debian member type")
                if packaged in entries and not entry.isdir():
                    raise ValueError("duplicate Debian payload path")
                entries[packaged] = (item,src.extractfile(entry).read() if entry.isfile() else None)
    root = tarfile.TarInfo("pkg")
    root.type = tarfile.DIRTYPE
    root.mode = 0o755
    with output.open("wb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as archive:
            archive.addfile(root)
            for name in sorted(entries):
                item,data = entries[name]
                archive.addfile(item, None if data is None else io.BytesIO(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("debian_directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    bundle(args.debian_directory, args.output)
