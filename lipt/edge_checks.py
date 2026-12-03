# SPDX-License-Identifier: MPL-2.0
"""Test the local packet-device entry point and observable ClientHello on TCP."""
import asyncio
import json
import socket
import sys
from pathlib import Path

from aioquic import tls
from aioquic.buffer import Buffer

from checks import require
from lab import Lab
from packets import packet
from ports import PacketSocket
from session import Client, Endpoint
from wire import ALPN, AuthError, PathError


async def visible_hello():
    async with Lab() as lab:
        seen = asyncio.get_running_loop().create_future()
        async def deny(reader, writer):
            try:
                # This fixture reads one OpenSSL ClientHello from this client.
                head = await reader.readexactly(5)
                require(head[0] == 22, "first record is not a TLS handshake")
                body = await reader.readexactly(int.from_bytes(head[3:5]))
                hello = tls.pull_client_hello(Buffer(data=body))
                if hello.alpn_protocols != [ALPN] or hello.server_name != "gateway.test":
                    raise AssertionError("fixture did not match both visible fields")
                seen.set_result(dict(sni=hello.server_name, alpn=hello.alpn_protocols,
                                     groups=hello.supported_groups,
                                     key_share_lengths=[len(key) for _, key in hello.key_share]))
            except Exception as exc:
                seen.set_exception(exc)
            finally:
                writer.close()
                await writer.wait_closed()
        async with await asyncio.start_server(deny, "127.0.0.1", 0) as server:
            ep = Endpoint("127.0.0.1", server.sockets[0].getsockname()[1], mode="tcp")
            client = Client(lab.identity, lab.port, [ep])
            try:
                await asyncio.wait_for(client.run(), 2)
            except PathError:
                require(client.active is None, "unexpected active tunnel")
            else:
                raise AssertionError("matched path remained usable")
            observed = await seen
            require(observed["groups"] == [tls.Group.X25519MLKEM768], "unexpected TLS groups")
            observed["ready"] = False
            return observed


async def rejected_credentials(mode, untrusted):
    async with Lab() as lab:
        if untrusted:
            from identity import Identity
            identity = Identity()
            identity.token = lab.identity.token
        else:
            identity = lab.identity
            lab.gateways[0].authorized = lambda: False
        lab.start(((0,mode),), identity=identity)
        try:
            await asyncio.wait_for(asyncio.shield(lab.task), 3)
        except (AuthError, PathError) as exc:
            require(isinstance(exc, AuthError) == untrusted, "incorrect denial category")
            require(not any(row[1] == "ready" for row in lab.client.history), "bad credentials accepted")
        else:
            raise AssertionError("rejected identity was accepted")
        return {"untrusted_certificate": untrusted, "revoked_device": not untrusted, "ready": False}


async def device_process():
    left, user = PacketSocket.pair()
    right, peer = PacketSocket.pair()
    fds = left.sock.fileno(), right.sock.fileno()
    proc = None
    try:
        cli = Path(__file__).with_name("run_devices.py")
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-B", str(cli), "--client-fd", str(fds[0]), "--gateway-fd",
            str(fds[1]), "--client-utun", "--mode", "udp", "--seconds", "0.6",
            pass_fds=fds, stdout=asyncio.subprocess.PIPE)
        async with asyncio.timeout(5):
            ready = json.loads(await proc.stdout.readline())
            require(ready["ready"], "child startup failed")
            for v, af in ((4,socket.AF_INET), (6,socket.AF_INET6)):
                prefix = af.to_bytes(4)
                up, down = packet(version=v), packet(version=v, client=False)
                await user.send(prefix + up)
                require(await peer.recv() == up, "child uplink")
                await peer.send(down)
                require(await user.recv() == prefix + down, "child downlink")
            require(await proc.wait() == 0, "child exit")
    finally:
        if proc is not None and proc.returncode is None:
            proc.kill()
            await proc.wait()
        for port in (left,user,right,peer):
            port.close()
    return {"entry_point": "run_devices.py", "families": [4,6], "process_exit": 0}


async def mtu_boundary():
    async with Lab() as lab:
        delivered = []
        for mode in ("udp", "tcp"):
            lab.start(((0, mode),))
            await lab.ready()
            for v, header in ((4,28), (6,48)):
                size = 1280 - header
                up, down = packet(size, v), packet(size, v, client=False)
                require(await lab.exchange(up, down) == (1280,1280), "inner MTU boundary")
            delivered.append(mode)
            await lab.stop()
        return {"inner_mtu": 1280, "families": [4,6], "modes": delivered}


async def transcript_vectors():
    from pq import proof
    from wire import SETTINGS
    binding = bytes(range(32))
    settings = bytes.fromhex("0500c0000201c0000202fd3a0000000000000000000000000001"
                             "fd3a0000000000000000000000000002")
    require(settings == SETTINGS, "settings encoding")
    client = "365de82e3c4ee1175a732dbbd46fb52edee4ce32196d3bc302cc0d77be883c98e8054e43a60f66e0b5881c6d96b4f129"
    server = "1bc8c66b8889af13269e064be793b4515b4eb0e624492b60516d20a0b841441dae15864273a459e03c6570affe7fc985"
    require(proof(bytes(32), b"C", binding).hex() == client, "OPEN proof")
    require(proof(bytes(32), b"S", binding, SETTINGS).hex() == server, "ACCEPT proof")
    return {"settings_bytes": len(settings), "verified_proofs": 2}
