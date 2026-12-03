# SPDX-License-Identifier: MPL-2.0
"""Bounded priority queue in front of the TLS record writer."""
import asyncio
from itertools import count
from wire import Kind, PathError


class WriteQueue:
    def __init__(self, write):
        self.write = write
        self.queue = asyncio.PriorityQueue(64)
        self.sequence = count()
        self.task = None

    async def send(self, kind, data):
        done = asyncio.get_running_loop().create_future()
        try:
            self.queue.put_nowait((int(kind == Kind.IP), next(self.sequence), kind, data, done))
        except asyncio.QueueFull as exc:
            raise PathError("TLS write queue full") from exc
        if self.task is None:
            self.task = asyncio.create_task(self.drain())
        try:
            await done
        finally:
            done.cancel()

    async def close(self):
        if self.task is not None:
            task = self.task
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        while not self.queue.empty():
            self.queue.get_nowait()[-1].cancel()

    async def drain(self):
        try:
            while not self.queue.empty():
                _, _, kind, data, done = self.queue.get_nowait()
                if done.cancelled():
                    continue
                try:
                    await self.write(kind, data)
                except asyncio.CancelledError:
                    done.cancel()
                    raise
                except Exception as exc:
                    if not done.done():
                        done.set_exception(exc)
                    while not self.queue.empty():
                        other = self.queue.get_nowait()[-1]
                        if not other.done():
                            other.set_exception(exc)
                    return
                if not done.done():
                    done.set_result(None)
        finally:
            self.task = None
