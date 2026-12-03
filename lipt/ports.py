# SPDX-License-Identifier: MPL-2.0
"""Packet boundaries at either a Unix packet socket or a preconfigured TUN fd."""
import asyncio
import os
import socket
import struct

from wire import MTU, ProtocolError


class PacketSocket:
    def __init__(self, sock):
        self.sock = sock
        self.sock.setblocking(False)

    @classmethod
    def pair(cls):
        return tuple(cls(s) for s in socket.socketpair(type=socket.SOCK_DGRAM))

    async def recv(self):
        return await asyncio.get_running_loop().sock_recv(self.sock, MTU + 1)

    async def send(self, packet):
        await asyncio.get_running_loop().sock_sendall(self.sock, packet)

    def close(self):
        self.sock.close()


class TunFD:
    """Caller owns fd and configures routes. Linux IFF_TUN|IFF_NO_PI or Darwin utun."""
    def __init__(self, fd, utun=False):
        self.fd = fd
        self.utun = utun
        os.set_blocking(fd, False)

    async def _ready(self, writing):
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        add = loop.add_writer if writing else loop.add_reader
        remove = loop.remove_writer if writing else loop.remove_reader
        def ready():
            remove(self.fd)
            if not future.done():
                future.set_result(None)
        add(self.fd, ready)
        try:
            await future
        finally:
            remove(self.fd)

    async def recv(self):
        while True:
            try:
                packet = os.read(self.fd, 65540)
                break
            except BlockingIOError:
                await self._ready(False)
        if not packet:
            raise OSError("TUN closed")
        if self.utun:
            if len(packet) < 5:
                raise ProtocolError("short utun header")
            family = struct.unpack("!I", packet[:4])[0]
            if (family, packet[4] >> 4) not in ((socket.AF_INET, 4), (socket.AF_INET6, 6)):
                raise ProtocolError("utun family mismatch")
            return packet[4:]
        return packet

    async def send(self, packet):
        if self.utun:
            family = socket.AF_INET6 if packet[0] >> 4 == 6 else socket.AF_INET
            packet = struct.pack("!I", family) + packet
        while True:
            try:
                if os.write(self.fd, packet) != len(packet):
                    raise OSError("partial TUN packet write")
                return
            except BlockingIOError:
                await self._ready(True)
