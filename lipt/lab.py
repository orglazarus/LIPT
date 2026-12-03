# SPDX-License-Identifier: MPL-2.0
"""Two loopback gateways, independent relay paths and packet interfaces."""
import asyncio
import tempfile
import time
from pathlib import Path
from functools import partial
from refresh import fetch_profile
from pq import sign_key
from wire import ALPN
from profiles import Profiles, issue
from contextlib import AsyncExitStack

from identity import Identity
from impairment import Relay
from ports import PacketSocket
from session import Client, Gateway


class Lab:
    def __init__(self):
        self.identity = Identity()
        self.stack = AsyncExitStack()
        self.gateways, self.relays, self.targets = [], [], []
        self.client = self.task = None
        self.signer = sign_key()
        self.generation = 0

    def pair(self):
        a, b = PacketSocket.pair()
        self.stack.callback(a.close)
        self.stack.callback(b.close)
        return a, b

    async def __aenter__(self):
        try:
            cache_dir = self.stack.enter_context(tempfile.TemporaryDirectory())
            self.profiles = Profiles(self.signer.public_key(), Path(cache_dir) / 'profile.json')
            self.port, self.user = self.pair()
            for _ in range(2):
                port, target = self.pair()
                gw = await Gateway(self.identity, port).start()
                self.stack.push_async_callback(gw.close)
                relay = await Relay(gw.number).start()
                self.stack.push_async_callback(relay.close)
                self.gateways.append(gw)
                self.relays.append(relay)
                self.targets.append(target)
            return self
        except BaseException:
            await self.stack.aclose()
            raise

    async def __aexit__(self, *args):
        await self.stop()
        await self.stack.aclose()

    async def stop(self):
        if self.task is not None:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None

    def start(self, paths=((0, "udp"), (0, "tcp"), (1, "udp"), (1, "tcp")),
              hostname="gateway.test", identity=None, timeout=0.35):
        if self.task is not None:
            raise RuntimeError("client already running")
        routes = []
        for i, mode, *carrier in paths:
            alpn = carrier[0] if carrier else ALPN
            routes.append(dict(ip="127.0.0.1", port=self.relays[i].port,
                               name=hostname, mode=mode, alpn=alpn))
        self.generation += 1
        signed = issue(self.signer, self.generation, int(time.time()) + 3600, routes)
        self.profiles.install(signed)
        for gateway in self.gateways:
            gateway.profile_bytes = signed
        endpoints = self.profiles.endpoints()
        self.client = Client(identity or self.identity, self.port, endpoints,
                             timeout=timeout, heartbeat=0.15)
        self.task = asyncio.create_task(self.client.run())

    async def restart(self):
        await self.stop()
        endpoints = await self.profiles.recover(partial(fetch_profile, self.identity))
        self.client = Client(self.identity, self.port, endpoints, timeout=0.5, heartbeat=0.15)
        self.task = asyncio.create_task(self.client.run())

    async def ready(self, index=0):
        async with asyncio.timeout(8):
            while self.client.active != index:
                if self.task.done():
                    self.task.result()
                await asyncio.sleep(0.005)

    async def exchange(self, up, down, target=0):
        async with asyncio.timeout(3):
            await self.user.send(up)
            received_up = await self.targets[target].recv()
            await self.targets[target].send(down)
            received_down = await self.user.recv()
            if received_up != up or received_down != down:
                raise AssertionError("IP payload mismatch")
        return len(up), len(down)
