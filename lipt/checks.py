# SPDX-License-Identifier: MPL-2.0
"""End-to-end tests with real TLS/QUIC sockets and deterministic path faults."""
import asyncio
import hashlib
import math
import socket
import time
from unittest.mock import patch

from impairment import Fault
from lab import Lab
from packets import packet
from ports import TunFD
from wire import ALPN, PathError


def require(ok, message):
    if not ok:
        raise AssertionError(message)


async def bulk(mode, seconds=0, alpn=ALPN):
    async with Lab() as lab:
        lab.start(((0, mode, alpn),))
        await lab.ready()
        start = time.monotonic()
        async def pump(source, sink, from_client):
            count = size = 0
            checksum = hashlib.sha256()
            samples, large = [], 0
            while size < 262144 or time.monotonic() - start < seconds:
                version = (4, 6)[count % 2]
                proto = ("udp", "tcp", "icmp")[count % 3]
                sent = packet((600, 1200)[count % 2], version, proto, from_client)
                large += len(sent) > 1024
                begin = time.perf_counter()
                await source.send(sent)
                arrived = await sink.recv()
                require(arrived == sent, "IP payload mismatch")
                if count % 64 == 0:
                    samples.append((time.perf_counter()-begin)*1000)
                checksum.update(arrived)
                count += 1
                size += len(arrived)
            samples.sort()
            return dict(bytes=size, packets=count, large_ip=large, sha256=checksum.hexdigest(),
                        sample_n=len(samples), latency_p50_ms=round(samples[math.ceil(len(samples)*0.5)-1],3),
                        latency_p95_ms=round(samples[math.ceil(len(samples)*0.95)-1],3))

        up, down = await asyncio.gather(pump(lab.user, lab.targets[0], True),
                                        pump(lab.targets[0], lab.user, False))
        return dict(mode=mode, alpn=alpn, up=up, down=down, duration_s=round(time.monotonic()-start, 3))


async def switch(case):
    async with Lab() as lab:
        paths = ((0,"udp"), (0,"tcp"), (1,"udp"))
        desired, target = 1, 0
        if case == "prefix":
            lab.relays[0].fault.blocked = {"tcp", "udp"}
            desired, target = 2, 1
        if case == "udp-denied":
            lab.relays[0].fault.blocked = {"udp"}
        if case in ("byte-cut", "time-cut"):
            paths = ((0,"udp"), (1,"tcp"))
            target = 1
        if case == "tcp-byte-cut":
            paths = ((0,"tcp"), (1,"udp"))
            target = 1
        lab.start(paths)
        start = time.monotonic()
        if case not in ("udp-denied", "prefix"):
            await lab.ready()
            await lab.exchange(packet(), packet(client=False))
            start = time.monotonic()
            if case in ("byte-cut", "tcp-byte-cut"):
                fault = Fault(limit_bytes=16384)
            elif case == "packet-cut":
                fault = Fault(limit_udp_packets=10)
            elif case == "time-cut":
                fault = Fault(stop_at=asyncio.get_running_loop().time()+0.08)
            elif case == "mtu":
                # The handshake is complete. A lower UDP ceiling should preserve this path.
                fault = Fault(mtu=1232)
                desired = 0
            elif case == "network-switch":
                fault = Fault(blocked={"udp","tcp"})
                desired, target = 2, 1
            else:
                raise ValueError(case)
            lab.relays[0].fault = fault
            if case in ("byte-cut","tcp-byte-cut","packet-cut"):
                async def discard_fixture_traffic():
                    while True:
                        await lab.targets[0].recv()
                drain = asyncio.create_task(discard_fixture_traffic())
                try:
                    for _ in range(48):
                        await lab.user.send(packet(850))
                        await asyncio.sleep(0.004)
                finally:
                    drain.cancel()
                    await asyncio.gather(drain, return_exceptions=True)
        await lab.ready(desired)
        elapsed_ms = round((time.monotonic()-start)*1000)
        size = 0
        while size < 65536:
            up, down = await lab.exchange(packet(900,6), packet(900,6,client=False), target)
            require(up == down, "fallback packet size mismatch")
            size += up
        if case == "mtu":
            await lab.exchange(packet(1232,6), packet(1232,6,client=False), target)
            require(lab.client.active == 0, "narrow path lost")
        else:
            require(bool(lab.relays[0].fault.dropped), "relay failed to inject fault")
        return dict(selected=paths[desired], elapsed_ms=elapsed_ms, verified_bytes_each_direction=size,
                    dropped=sum(lab.relays[0].fault.dropped.values()),
                    events=[row[1:] for row in lab.client.history])


async def blackout(allow_control):
    async with Lab() as lab:
        for r in lab.relays:
            r.fault.blocked={"udp","tcp"}
        control_ok = False
        if allow_control:
            async def send_ok(reader, writer):
                writer.write(b"allowed")
                await writer.drain()
                writer.close()
            async with await asyncio.start_server(send_ok, "127.0.0.1", 0) as allowed:
                r, w = await asyncio.open_connection("127.0.0.1", allowed.sockets[0].getsockname()[1])
                control_ok = await r.read() == b"allowed"
                w.close()
                await w.wait_closed()
            require(control_ok,"allowed service missing")
        lab.start(timeout=0.2)
        await lab.user.send(packet())
        try:
            await asyncio.wait_for(asyncio.shield(lab.task), 6)
        except PathError as exc:
            require("exhausted" in str(exc), "unexpected terminal reason")
        else:
            raise AssertionError("missing terminal failure")
        require(all(row[1]=="path_failed" for row in lab.client.history), "unexpected connection")
        for target in lab.targets:
            try:
                target.sock.recv(65535)
            except BlockingIOError:
                continue
            raise AssertionError("packet escaped")
        return dict(attempts=len(lab.client.history), allowed_control=control_ok, delivered=0)


async def cached_dns():
    async with Lab() as lab:
        loop = asyncio.get_running_loop()
        original = loop.getaddrinfo
        calls = 0
        for label in ("NXDOMAIN", "timeout", "wrong-address"):
            async def bad_resolver(host, *args, **kw):
                nonlocal calls
                if host == "gateway.test":
                    calls += 1
                    if label == "timeout":
                        raise TimeoutError("DNS deadline")
                    if label == "wrong-address":
                        return await original("127.0.0.2", *args, **kw)
                    raise socket.gaierror(socket.EAI_NONAME, "NXDOMAIN")
                return await original(host, *args, **kw)
            with patch.object(loop, "getaddrinfo", bad_resolver):
                try:
                    answer = await loop.getaddrinfo("gateway.test", 443)
                    require(label == "wrong-address" and answer[0][4][0] == "127.0.0.2",
                            "wrong response not injected")
                except (TimeoutError, socket.gaierror):
                    require(label != "wrong-address", "unexpected resolver failure")
                before = calls
                if label == "NXDOMAIN":
                    lab.start()
                else:
                    await lab.restart()
                await lab.ready()
                await lab.exchange(packet(), packet(client=False))
                await lab.stop()
                require(calls == before, "cached connection looked up the gateway name")
        return dict(dns=["NXDOMAIN", "timeout", "wrong-address"], cached_restart=True,
                    gateway_name_queries_during_connect=0)


async def loss_delay():
    async with Lab() as lab:
        f = lab.relays[0].fault = Fault(latency=0.006, drop_every=12)
        lab.start(((0,"udp"),),timeout=1)
        await lab.ready()
        delivered = 0
        samples=[]
        for _ in range(45):
            pkt=packet(380)
            t=time.monotonic()
            await lab.user.send(pkt)
            try:
                async with asyncio.timeout(0.10):
                    require(await lab.targets[0].recv()==pkt, "reordered test packet")
                    samples.append(round((time.monotonic()-t)*1000,2))
                    delivered+=1
            except TimeoutError:
                continue
        require(0 < delivered < 45 and f.dropped, "loss or delivery missing")
        return dict(sent=45,delivered=delivered,one_way_ms_median=sorted(samples)[len(samples)//2],
                    ciphertext_drops=sum(f.dropped.values()))


async def packet_ports():
    async with Lab() as lab:
        lab.port=TunFD(lab.port.sock.fileno(),utun=True)
        gw=lab.gateways[0]
        gw.port=TunFD(gw.port.sock.fileno())
        lab.start(((0,"tcp"),))
        await lab.ready()
        for version, family in ((4,socket.AF_INET),(6,socket.AF_INET6)):
            up,down=packet(version=version),packet(version=version,client=False)
            prefix=family.to_bytes(4)
            await lab.user.send(prefix+up)
            require(await lab.targets[0].recv()==up,"utun ingress")
            await lab.targets[0].send(down)
            require(await lab.user.recv()==prefix+down,"utun egress")
        return dict(linux_packet_fd=True, darwin_family_prefix=True)
