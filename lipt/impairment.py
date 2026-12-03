# SPDX-License-Identifier: MPL-2.0
"""Fault injection on loopback ciphertext. No packet inspection or external targets."""
import asyncio
import socket
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class Fault:
    blocked: set = field(default_factory=set)
    directions: set = field(default_factory=set)
    limit_bytes: int = 0
    limit_udp_packets: int = 0
    stop_at: float = 0
    mtu: int = 0
    latency: float = 0
    drop_every: int = 0
    count: Counter = field(default_factory=Counter)
    dropped: Counter = field(default_factory=Counter)

    def allow(self, mode, direction, data):
        key = (mode, direction)
        self.count[key] += 1
        self.count[key + ("bytes",)] += len(data)
        reject = (mode in self.blocked or key in self.directions or
                  (self.stop_at and asyncio.get_running_loop().time() >= self.stop_at) or
                  (self.limit_bytes and self.count[key + ("bytes",)] > self.limit_bytes) or
                  (mode == "udp" and self.limit_udp_packets and self.count[key] > self.limit_udp_packets) or
                  (mode == "udp" and self.mtu and len(data) > self.mtu) or
                  (mode == "udp" and self.drop_every and self.count[key] % self.drop_every == 0))
        if reject:
            self.dropped[key] += 1
        return not reject


class UdpSide(asyncio.DatagramProtocol):
    def __init__(self, relay):
        self.relay = relay
        self.peers = {}

    def close(self):
        for sock in self.peers.values():
            asyncio.get_running_loop().remove_reader(sock.fileno())
            sock.close()

    def reply(self, sock, client):
        data = sock.recv(65535)
        self.forward("down", self.relay.front.sendto, data, client)

    def datagram_received(self, data, addr):
        r = self.relay
        if addr not in self.peers:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sock.bind(("127.0.0.1", 0))
            self.peers[addr] = sock
            asyncio.get_running_loop().add_reader(sock.fileno(), self.reply, sock, addr)
        self.forward("up", self.peers[addr].sendto, data, ("127.0.0.1", r.target))

    def forward(self, direction, send, data, dest):
        if self.relay.fault.allow("udp", direction, data):
            if self.relay.fault.latency:
                asyncio.get_running_loop().call_later(
                    self.relay.fault.latency, self.send_if_open, send, data, dest)
            else:
                send(data, dest)

    def send_if_open(self, send, data, dest):
        if not self.relay.front.is_closing():
            send(data, dest)


class Relay:
    def __init__(self, target):
        self.target = target
        self.fault = Fault()
        self.tasks = set()

    async def start(self):
        loop = asyncio.get_running_loop()
        self.server = await asyncio.start_server(self.tcp, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        self.front, self.udp = await loop.create_datagram_endpoint(lambda: UdpSide(self),
                                                           local_addr=("127.0.0.1", self.port))
        return self

    async def tcp(self, reader, writer):
        from session import until_one_finishes
        task = asyncio.current_task()
        self.tasks.add(task)
        other = None
        async def copy(src, dst, side):
            while chunk := await src.read(8192):
                if self.fault.allow("tcp", side, chunk):
                    if self.fault.latency:
                        await asyncio.sleep(self.fault.latency)
                    dst.write(chunk)
                    await dst.drain()
        try:
            rx, other = await asyncio.open_connection("127.0.0.1", self.target)
            await until_one_finishes(copy(reader, other, "up"), copy(rx, writer, "down"))
        except ConnectionRefusedError:
            self.fault.count["tcp_upstream_refused"] += 1
        except (ConnectionResetError, BrokenPipeError):
            self.fault.count["tcp_reset"] += 1
        finally:
            if other:
                other.close()
            writer.close()
            self.tasks.discard(task)

    async def close(self):
        self.front.close()
        self.udp.close()
        self.server.close()
        await self.server.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
