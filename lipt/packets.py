# SPDX-License-Identifier: MPL-2.0
"""Valid test IP packets with UDP, TCP or ICMP headers and checksums."""
import os
import struct
from wire import V4, V6, checksum


def packet(size=500, version=4, proto="udp", client=True):
    v4 = version == 4
    src, dst = (V4 if v4 else V6)[::1 if client else -1]
    number = {"udp": 17, "tcp": 6, "icmp": 1 if v4 else 58}[proto]
    payload = os.urandom(size)
    if proto == "udp":
        segment = struct.pack("!HHHH", 15100, 15101, 8 + size, 0) + payload
        offset = 6
    elif proto == "tcp":
        segment = struct.pack("!HHIIHHHH", 15100, 15101, 1, 1, 0x5018, 4096, 0, 0) + payload
        offset = 16
    else:
        kind = (8 if v4 else 128) if client else (0 if v4 else 129)
        segment = struct.pack("!BBHHH", kind, 0, 0, 1, 1) + payload
        offset = 2
    pseudo = src + dst + (struct.pack("!BBH", 0, number, len(segment)) if v4
                          else struct.pack("!I3xB", len(segment), number))
    value = checksum((b"" if v4 and proto == "icmp" else pseudo) + segment)
    if proto == "udp" and value == 0:
        value = 65535
    segment = segment[:offset] + struct.pack("!H", value) + segment[offset+2:]
    if v4:
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(segment)+20, 0, 0x4000, 64,
                          number, 0, src, dst)
        hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    else:
        hdr = struct.pack("!IHBB16s16s", 6 << 28, len(segment), number, 64, src, dst)
    return hdr + segment
