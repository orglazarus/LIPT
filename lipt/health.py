# SPDX-License-Identifier: MPL-2.0
"""One authenticated connection owns all its timers, challenges and replies."""
import asyncio
import hmac
import secrets
import time
from wire import Kind, PathError


class Health:
    def __init__(self, link, timeout, heartbeat):
        self.link, self.timeout, self.heartbeat = link, timeout, heartbeat
        self.ready = asyncio.Event()
        self.reply = asyncio.Event()
        self.challenge = None
        self.last_rx = self.last_proof = time.monotonic()
        self.probes = 0

    def received_ip(self):
        self.last_rx = time.monotonic()

    def received_pong(self, payload):
        if self.challenge is not None and hmac.compare_digest(payload, self.challenge):
            self.reply.set()

    async def probe(self, size, repeat=False):
        self.challenge = secrets.token_bytes(size)
        self.reply.clear()
        deadline = time.monotonic() + self.timeout
        try:
            async with asyncio.timeout(self.timeout):
                while True:
                    self.probes += 1
                    await self.link.send(Kind.PING, self.challenge)
                    interval = min(0.2, self.timeout/3) if repeat else self.timeout
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    try:
                        await asyncio.wait_for(self.reply.wait(), min(interval, remaining))
                        self.last_proof = time.monotonic()
                        return
                    except TimeoutError:
                        if not repeat or time.monotonic() >= deadline:
                            raise
        finally:
            self.challenge = None

    async def monitor(self, on_ready):
        try:
            await self.probe(64, repeat=True)
        except TimeoutError as exc:
            raise PathError("startup data probe timeout") from exc
        self.ready.set()
        on_ready()
        misses = 0
        while True:
            interval = self.heartbeat * (0.8 + secrets.randbelow(401)/1000)
            await asyncio.sleep(interval)
            now = time.monotonic()
            if not misses and now-self.last_rx < interval and now-self.last_proof < 3*self.heartbeat:
                continue
            try:
                await self.probe(8 + secrets.randbelow(25))
                misses = 0
            except TimeoutError as exc:
                misses += 1
                if misses >= 2:
                    raise PathError("data carrier health timeout") from exc
