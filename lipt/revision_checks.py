# SPDX-License-Identifier: MPL-2.0
"""Regressions for recovery, session replacement, liveness and authenticated padding."""
import asyncio
from contextlib import AsyncExitStack
import time
from unittest.mock import patch

from checks import require
from impairment import Fault
from lab import Lab
from packets import packet
from pq import build_proof, valid_proof
from profiles import issue
from transport import QUICLink, dial
from wire import ALPN, AuthError, Kind, PathError, encode
from write_queue import WriteQueue


async def first_loss(kind):
    async with Lab() as lab:
        calls = []
        original = QUICLink.send
        async def lose_once(link, frame, data):
            if frame == kind:
                calls.append(time.monotonic())
                if len(calls) == 1:
                    return
            await original(link, frame, data)
        with patch.object(QUICLink, "send", lose_once):
            lab.start(((0,"udp"),))
            await lab.ready()
            await lab.exchange(packet(), packet(client=False))
        require(len(calls) >= 2 and lab.client.active == 0, "startup did not retry")
        return {"lost": kind.name, "retry_ms": round((calls[1]-calls[0])*1000), "path": 0}


async def clock_recovery():
    async with Lab() as lab:
        lab.start()
        await lab.ready()
        await lab.stop()
        p = lab.profiles
        body = p.decode(p.cache.read_bytes())
        end = body["expires"]
        fresh = issue(lab.signer, body["generation"]+1, end+5000, body["routes"])
        served = 0
        async def local_fetch(routes):
            nonlocal served
            require(routes and routes[0].address == "127.0.0.1", "bad recovery endpoint")
            served += 1
            return fresh
        with patch.object(p, "now", return_value=end+300):
            require(p.endpoints(), "allowed skew rejected")
        with patch.object(p, "now", return_value=end+86401):
            try:
                await p.recover(local_fetch)
            except AuthError:
                require(served == 0, "fetch beyond deadline")
            else:
                raise AssertionError("unbounded profile grace")
        with patch.object(p, "now", return_value=end+301):
            try:
                p.endpoints()
            except AuthError:
                require(served == 0, "unexpected traffic")
            else:
                raise AssertionError("expired profile opened a data channel")
            async def old_reply(routes):
                return p.cache.read_bytes()
            try:
                await p.recover(old_reply)
            except AuthError:
                require(p.decode(p.cache.read_bytes()) == body, "stale refresh replaced cache")
            else:
                raise AssertionError("stale profile refresh succeeded")
            require(await p.recover(local_fetch), "recovery failed")
        return {"skew_s": 300, "grace_data_allowed": False, "refreshes": served,
                "stale_refresh_rejected": True, "expired_after_24h": True}


async def late_socket():
    async with Lab() as lab, AsyncExitStack() as stack:
        async def open_link():
            link = await stack.enter_async_context(dial("udp","127.0.0.1", lab.gateways[0].number,
                                                        "gateway.test", lab.identity, 1))
            await link.send(Kind.OPEN, build_proof(lab.identity.token, b"C", link.binding))
            require((await link.recv())[0] == Kind.ACCEPT, "expected ACCEPT")
            return link
        old = await open_link()
        new = await open_link()
        await new.send(Kind.PING, b"new-ready")
        require(await new.recv() == (Kind.PONG, b"new-ready"), "new connection failed")
        await old.send(Kind.PING, b"late-old")
        try:
            await asyncio.wait_for(old.recv(), 1)
        except PathError:
            require(new.binding != old.binding, "equal exporter on independent connections")
        else:
            raise AssertionError("late old connection acquired the TUN")
        pkt = packet()
        await new.send(Kind.IP, pkt)
        require(await lab.targets[0].recv() == pkt, "stale socket broke active route")
        down = packet(client=False)
        await lab.targets[0].send(down)
        require(await new.recv() == (Kind.IP, down), "reverse path lost")
        return {"older_activation_rejected": True, "new_path_bidirectional": True}


async def priority():
    order = []
    hold, started = asyncio.Event(), asyncio.Event()
    async def record(kind, data):
        order.append(kind.name)
        if len(order) == 1:
            started.set()
            await hold.wait()
    q = WriteQueue(record)
    first = asyncio.create_task(q.send(Kind.IP,b"a"))
    await started.wait()
    second = asyncio.create_task(q.send(Kind.IP,b"b"))
    third = asyncio.create_task(q.send(Kind.PING,b"c"))
    await asyncio.sleep(0)
    hold.set()
    await asyncio.gather(first,second,third)
    require(order == ["IP","PING","IP"], "control queue priority")
    return {"write_order":order}


async def padding():
    key, binding = bytes(32), bytes(range(32))
    counts = []
    for role, minimum in ((b"C",48),(b"S",90)):
        for n in (0,1,64):
            with patch("pq.secrets.randbelow", return_value=n):
                buf = build_proof(key, role, binding)
            require(len(buf)==minimum+n and valid_proof(key,role,binding,buf), "padding rejected")
            require(not valid_proof(key,role,binding,buf[:-1]+bytes([buf[-1]^1])), "tamper accepted")
            counts.append(len(buf))
    return {"tested_payload_lengths": counts}


async def one_way():
    async with Lab() as lab:
        lab.start(((0,"udp"),(1,"tcp")))
        await lab.ready()
        async def downstream():
            while True:
                await lab.targets[0].send(packet(120, client=False))
                await asyncio.sleep(0.015)
        async def drain():
            count = 0
            while True:
                await lab.user.recv()
                count += 1
                received[0] = count
        received = [0]
        tasks = [asyncio.create_task(downstream()), asyncio.create_task(drain())]
        lab.relays[0].fault = Fault(directions={("udp","up")})
        try:
            await lab.ready(1)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        require(received[0] > 4, "reverse traffic missing")
        await lab.exchange(packet(), packet(client=False), 1)
        return {"healthy_downstream_packets":received[0], "failed_direction":"up",
                "recovered_on":"tcp"}


async def silent_open(mode, alpn=ALPN):
    async with Lab() as lab:
        codes = []
        for bad in ("proof","type","length"):
            async with dial(mode,"127.0.0.1",lab.gateways[0].number,"gateway.test",lab.identity,1,alpn) as link:
                raw = {"proof": encode(Kind.OPEN, bytes(48)),
                       "type": bytes.fromhex("02ff0000"), "length": bytes.fromhex("02010001ff")}[bad]
                if alpn == "h2":
                    await link.http.write(Kind.OPEN, raw)
                elif alpn == "h3":
                    link.http.write(Kind.OPEN, raw)
                    link.transmit()
                elif mode == "udp":
                    link._quic.send_stream_data(0, raw)
                    link.transmit()
                else:
                    await link.write_plain(raw)
                try:
                    await asyncio.wait_for(link.recv(), 2)
                except (PathError, ConnectionResetError) as exc:
                    status = "TCP reset" if isinstance(exc, ConnectionResetError) else str(exc)
                    allowed = {"QUIC closed (0)"} if mode == "udp" else {"TCP EOF","TCP reset"}
                    require(status in allowed,
                            f"unexpected pre-auth close {status}")
                    codes.append(status)
                else:
                    raise AssertionError("unexpected pre-auth application response")
        return {"alpn":alpn, "inputs":["proof","type","length"], "close_observed":codes}


async def http_failover():
    async with Lab() as lab:
        lab.relays[0].fault = Fault(blocked={"udp"})
        lab.start(((0,"udp","h3"), (0,"tcp","h2")))
        await lab.ready(1)
        await lab.exchange(packet(1232,6), packet(1232,6,client=False))
        return {"selected":"h2", "inner_ipv6_bytes":1280}


async def refresh_on_wire(mode, alpn):
    async with Lab() as lab:
        lab.start(((0, mode, alpn),))
        await lab.ready()
        await lab.stop()
        p = lab.profiles
        old = p.decode(p.cache.read_bytes())
        end = old["expires"]
        fresh = issue(lab.signer, 2, end+5000, old["routes"])
        gw = lab.gateways[0]
        gw.profile_bytes = fresh
        activated = gw.sequence
        from refresh import fetch_profile
        with patch.object(p, "now", return_value=end+302):
            async def fetch(routes):
                result = await fetch_profile(lab.identity, routes)
                require(gw.sequence == activated, "refresh acquired a data session")
                return result
            require(await p.recover(fetch), "refresh failed")
            await lab.restart()
            await lab.ready()
            await lab.exchange(packet(), packet(client=False))
        require(p.cache.read_bytes() == fresh, "incorrect cached profile")
        return {"alpn": alpn, "signed_generation": 2, "data_resumed": True}
