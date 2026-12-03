#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify a Linux LIPT server release and activate a pool from piped enrollment data."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


PACKAGE_LIMIT = 128 * 1024 * 1024
REQUIRED = {"lipt", "admin.py", "runner.py", "gateway.py", "pkg/usr/bin/slirp4netns"}


def verified_copy(source, destination, expected):
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as src, destination.open("xb") as dst:
        while chunk := src.read(1024 * 1024):
            size += len(chunk)
            if size > PACKAGE_LIMIT:
                raise ValueError("archive exceeds size limit")
            digest.update(chunk)
            dst.write(chunk)
    if digest.hexdigest() != expected:
        raise ValueError("archive SHA-256 differs from the trusted release checksum")


def unpack(archive, target):
    target.mkdir(mode=0o755)
    size = 0
    seen = set()
    regular = set()
    links = []
    with tarfile.open(archive, "r:gz") as package:
        for entry in package:
            path = PurePosixPath(entry.name)
            if (not path.parts or path.is_absolute() or ".." in path.parts
                    or str(path) != entry.name.rstrip("/") or path in seen):
                raise ValueError("invalid or duplicate archive path")
            if str(path) not in REQUIRED and path.parts[0] != "pkg":
                raise ValueError("unexpected archive path")
            seen.add(path)
            size += entry.size
            if len(seen) > 1024 or size > PACKAGE_LIMIT:
                raise ValueError("unpacked archive exceeds size limit")
            dest = target / path
            dest.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
            if entry.isdir():
                dest.mkdir(mode=0o755, exist_ok=True)
            elif entry.isfile():
                with package.extractfile(entry) as src, dest.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                dest.chmod(0o755 if entry.mode & 0o111 else 0o644)
                regular.add(str(path))
            elif entry.issym() and path.parts[0] == "pkg":
                name = entry.linkname
                if Path(name).name != name or name in ("", ".", ".."):
                    raise ValueError("library alias must reference a file in its own directory")
                links.append((dest, name))
            else:
                raise ValueError("unsupported archive member type")
    if not REQUIRED.issubset(regular):
        raise ValueError("server archive is incomplete")
    for dest, name in links:
        if str((dest.parent / name).relative_to(target)) not in regular:
            raise ValueError("library alias has no regular target")
        dest.symlink_to(name)
    if not os.access(target / "lipt", os.X_OK) or not os.access(target / "pkg/usr/bin/slirp4netns", os.X_OK):
        raise ValueError("missing executable mode on server binaries")


def contents(directory):
    result = {}
    for p in directory.rglob("*"):
        info = p.lstat()
        mode = info.st_mode
        if stat.S_ISLNK(mode):
            value = os.readlink(p)
        elif stat.S_ISREG(mode):
            value = hashlib.sha256(p.read_bytes()).hexdigest()
        elif stat.S_ISDIR(mode):
            value = None
        else:
            raise ValueError("unexpected object in runtime")
        result[str(p.relative_to(directory))] = (info.st_uid, mode, value)
    return result


def install_runtime(staged, destination):
    if destination.is_symlink():
        raise ValueError("refusing runtime symlink")
    if destination.exists():
        if contents(destination) != contents(staged):
            raise ValueError("runtime already exists with different contents; choose a fresh release directory")
    else:
        staged.rename(destination)


def check_host(runtime):
    for tool in ("ip", "ss", "nft", "systemctl", "systemd-creds"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"missing required server tool: {tool}")
    if not Path("/dev/net/tun").is_char_device():
        raise RuntimeError("TUN device /dev/net/tun is unavailable")
    pkg = runtime / "pkg/usr"
    env = dict(os.environ, LD_LIBRARY_PATH=str(pkg / "lib/x86_64-linux-gnu"))
    subprocess.run([str(pkg / "bin/slirp4netns"), "--version"], env=env, check=True,
                   stdout=subprocess.DEVNULL, timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--sha256", required=True, help="trusted 64-character digest")
    parser.add_argument("--check", action="store_true", help="validate only the archive")
    parser.add_argument("--runtime", type=Path, default=Path("/opt/lipt-pool"))
    parser.add_argument("--pool")
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    digest = args.sha256.lower()
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        parser.error("invalid SHA-256")
    if args.check:
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "runtime.tgz"
            verified_copy(args.archive, archive, digest)
            unpack(archive, Path(temp) / "runtime")
        print("Release archive verified")
        return
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.geteuid() != 0:
        parser.error("activation requires root on Linux x86_64")
    if not args.pool or not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", args.pool):
        parser.error("supply --pool NAME")
    if args.port is None or not 1024 <= args.port <= 65535:
        parser.error("supply --port in 1024..65535")
    if sys.stdin.isatty():
        parser.error("pipe the operator server descriptor to stdin")
    if args.runtime.parent != Path("/opt") or not re.fullmatch(r"lipt-pool(?:-[a-zA-Z0-9._-]+)?",args.runtime.name):
        parser.error("--runtime must be /opt/lipt-pool or /opt/lipt-pool-RELEASE")
    os.umask(0o022)
    with Path("/run/lipt-pool-install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for directory in (Path("/opt"), args.runtime):
            if directory.exists() or directory.is_symlink():
                info = directory.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError("installation directory must be protected and owned by root")
        with tempfile.TemporaryDirectory(dir="/opt") as temp:
            archive = Path(temp) / "release.tgz"
            stage = Path(temp) / "runtime"
            verified_copy(args.archive, archive, digest)
            unpack(archive, stage)
            check_host(stage)
            install_runtime(stage, args.runtime)
        subprocess.run(["/usr/bin/python3", "-B", str(args.runtime / "admin.py"),
                        "install", args.pool, "--port", str(args.port)], check=True)
    print(f"lipt-pool-{args.pool}.service is enabled and its pinned TLS/H2 listener is ready")


if __name__ == "__main__":
    main()
