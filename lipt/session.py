# SPDX-License-Identifier: MPL-2.0
"""LIPT/2 client, gateway and single-device point-to-point session."""
import asyncio
from health import Health
from collections import deque
import time
from dataclasses import dataclass
from OpenSSL import SSL

from pq import build_proof, valid_proof
from transport import dial, listeners
from wire import ALPN, AuthError, Kind, PathError, ProtocolError, check_ip

NETWORK_ERRORS = (TimeoutError, OSError, EOFError, SSL.Error)


async def until_one_finishes(*coroutines):
    tasks = [asyncio.create_task(c) for c in coroutines]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def forward(port, link, from_client):
    while True:
        packet = await port.recv()
        check_ip(packet, from_client)
        await link.send(Kind.IP, packet)


class Gateway:
    def __init__(self, identity, port, authorized=None):
        self.identity, self.port = identity, port
        self.profile_bytes = None
        self.authorized = authorized or (lambda: True)
        self.tasks = set()
        self.errors = deque(maxlen=64)
        self.owner = None
        self.lock = asyncio.Lock()
        self.sequence = self.active_generation = 0

    def spawn(self, coroutine):
        if len(self.tasks) >= 32:
            coroutine.close()
            return False
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.finished)
        return True

    def finished(self, task):
        self.tasks.remove(task)
        if not task.cancelled() and task.exception() is not None:
            self.errors.append(task.exception())

    async def start(self):
        self.tcp, self.udp, self.number = await listeners(self.identity, self.spawn, self.handle)
        return self

    async def close(self):
        self.tcp.close()
        self.udp.close()
        await self.tcp.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def handle(self, link):
        kind, data = await asyncio.wait_for(link.recv(), 2)
        role = {Kind.OPEN: b"C", Kind.REFRESH: b"R"}.get(kind)
        if role is None or not valid_proof(self.identity.token, role, link.binding, data) or not self.authorized():
            return
        link.authenticated = True
        if kind == Kind.REFRESH:
            if self.profile_bytes is not None:
                await link.send(Kind.PROFILE, self.profile_bytes)
                if await asyncio.wait_for(link.recv(), 2) != (Kind.ACK, b""):
                    raise ProtocolError("expected profile acknowledgement")
            return
        self.sequence += 1
        generation, owner_task = self.sequence, asyncio.current_task()
        await link.send(Kind.ACCEPT, build_proof(self.identity.token, b"S", link.binding))
        client_confirmed = asyncio.Event()

        async def claim():
            async with self.lock:
                if generation < self.active_generation:
                    raise PathError("superseded connection")
                if self.owner is not None and not self.owner.done():
                    self.owner.cancel()
                    await asyncio.gather(self.owner, return_exceptions=True)
                self.owner, self.active_generation = owner_task, generation
                client_confirmed.set()

        async def inbound():
            while True:
                kind, data = await link.recv()
                if kind == Kind.IP:
                    if not client_confirmed.is_set():
                        raise ProtocolError("data before readiness")
                    check_ip(data, True)
                    await self.port.send(data)
                elif kind == Kind.PING:
                    if not client_confirmed.is_set():
                        await claim()
                    await link.send(Kind.PONG, data)
                else:
                    raise ProtocolError("unexpected message at gateway")
        async def outbound():
            await client_confirmed.wait()
            await forward(self.port, link, False)
        await until_one_finishes(inbound(), outbound())


@dataclass(frozen=True)
class Endpoint:
    address: str
    port: int
    name: str = "gateway.test"
    mode: str = "udp"
    alpn: str = ALPN


class Client:
    def __init__(self, identity, port, endpoints, *, timeout=1.0, heartbeat=5.0):
        self.identity, self.port = identity, port
        self.endpoints = endpoints
        self.timeout, self.heartbeat = timeout, heartbeat
        self.history = deque(maxlen=256)
        self.active = None
        self.finished = asyncio.Event()
        self.scope = None
        self.running = False

    def log(self, event, i, detail=""):
        self.history.append((round(time.monotonic(), 6), event, i, detail))

    async def run(self):
        if self.running:
            raise RuntimeError("client already running")
        self.running = True
        try:
            for i, ep in enumerate(self.endpoints):
                try:
                    async with dial(ep.mode, ep.address, ep.port, ep.name,
                                    self.identity, self.timeout, ep.alpn) as link:
                        self.scope = link
                        async with asyncio.timeout(self.timeout):
                            await link.send(Kind.OPEN, build_proof(self.identity.token, b"C", link.binding))
                            kind, data = await link.recv()
                        if kind != Kind.ACCEPT or not valid_proof(self.identity.token, b"S", link.binding, data):
                            raise AuthError("gateway rejected device or settings proof")
                        await self.transfer(link, i)
                except NETWORK_ERRORS as exc:
                    self.log("path_failed", i, type(exc).__name__ + ": " + str(exc))
                finally:
                    self.active = self.scope = None
            raise PathError("all configured paths exhausted")
        finally:
            self.running = False
            self.finished.set()

    async def transfer(self, link, i):
        health = Health(link, self.timeout, self.heartbeat)
        def publish_ready():
            if self.scope is not link:
                raise PathError("stale connection")
            self.active = i
            self.log("ready", i)

        async def inbound():
            while True:
                kind, data = await link.recv()
                if kind == Kind.PONG:
                    health.received_pong(data)
                elif kind == Kind.IP:
                    check_ip(data, False)
                    health.received_ip()
                    await self.port.send(data)
                else:
                    raise ProtocolError("unexpected message at client")

        async def outbound():
            await health.ready.wait()
            await forward(self.port, link, True)
        await until_one_finishes(inbound(), health.monitor(publish_ready), outbound())
