# SPDX-License-Identifier: MPL-2.0
"""LIPT/2 framing and point-to-point IP policy."""
import ipaddress
import struct
from enum import IntEnum

ALPN = "lipt/2"
CARRIERS = {"tcp": (ALPN, "h2"), "udp": (ALPN, "h3")}
VERSION = 2
MAX_PAD = 64
DATAGRAM_IP = 1024
MTU = 1280
HEADER = struct.Struct("!BBH")
V4 = tuple(ipaddress.ip_address(x).packed for x in ("192.0.2.1", "192.0.2.2"))
V6 = tuple(ipaddress.ip_address(x).packed for x in ("fd3a::1", "fd3a::2"))
SETTINGS = struct.pack("!H", MTU) + b"".join(V4 + V6)


class Kind(IntEnum):
    OPEN = 1
    ACCEPT = 2
    IP = 3
    PING = 4
    PONG = 5
    REFRESH = 7
    PROFILE = 8
    ACK = 9


DATA = (Kind.IP, Kind.PING, Kind.PONG)


class ProtocolError(ValueError):
    pass


class AuthError(Exception):
    pass


class PathError(ConnectionError):
    pass


def parse_header(header):
    version, kind, length = HEADER.unpack(header)
    if version != VERSION or kind not in Kind._value2member_map_:
        raise ProtocolError("unknown version or type")
    kind = Kind(kind)
    lower, upper = {Kind.OPEN: (48, 48 + MAX_PAD), Kind.ACCEPT: (90, 90 + MAX_PAD),
                    Kind.IP: (20, MTU), Kind.PING: (8, MTU),
                    Kind.PONG: (8, MTU), Kind.REFRESH: (48, 48 + MAX_PAD),
                    Kind.PROFILE: (1, 32768), Kind.ACK: (0, 0)}[kind]
    if not lower <= length <= upper:
        raise ProtocolError("invalid payload length")
    return kind, length


def encode(kind, payload):
    header = HEADER.pack(VERSION, kind, len(payload))
    parse_header(header)
    return header + payload


def check_ip(packet, from_client):
    """A bounded point-to-point route. IPv4 fragments and IPv6 headers stay opaque."""
    if not 20 <= len(packet) <= MTU:
        raise ProtocolError("IP length outside negotiated MTU")
    version = packet[0] >> 4
    if version == 4:
        ihl = (packet[0] & 15) * 4
        if not 20 <= ihl <= len(packet) or int.from_bytes(packet[2:4]) != len(packet):
            raise ProtocolError("IPv4 length")
        if checksum(packet[:ihl]) != 0:
            raise ProtocolError("IPv4 checksum")
        addrs = packet[12:16], packet[16:20]
        expected = V4
    elif version == 6:
        if len(packet) < 40 or 40 + int.from_bytes(packet[4:6]) != len(packet):
            raise ProtocolError("IPv6 length")
        addrs = packet[8:24], packet[24:40]
        expected = V6
    else:
        raise ProtocolError("IP version")
    if addrs != (expected if from_client else expected[::-1]):
        raise ProtocolError("IP source or destination outside assigned route")


def checksum(data):
    if len(data) % 2:
        data += bytes(1)
    total = sum(x[0] for x in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535
