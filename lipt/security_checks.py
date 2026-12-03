# SPDX-License-Identifier: MPL-2.0
"""Negative identity, key-exchange, parsing and profile checks for LIPT/2."""
import asyncio
import copy
import json
import time
from unittest.mock import patch
from OpenSSL import SSL
from aioquic import tls
from aioquic.asyncio import connect, QuicConnectionProtocol

from checks import require
from lab import Lab
from packets import packet
from pq import proof
from profiles import Profiles, issue
from transport import dial
from wire import ALPN, AuthError, Kind, PathError, ProtocolError, check_ip, parse_header


async def negative_identity(mode, bad_name):
    async with Lab() as lab:
        identity=copy.copy(lab.identity)
        if not bad_name:
            identity.token=bytes(32)
        lab.start(((0,mode),(1,"tcp")), "wrong.test" if bad_name else "gateway.test", identity)
        try:
            await asyncio.wait_for(asyncio.shield(lab.task),4)
        except (AuthError, PathError) as exc:
            require(isinstance(exc, AuthError) == bad_name, "incorrect failure category")
        else:
            raise AssertionError("identity failure did not stop the client")
        require(not any(row[1] == "ready" for row in lab.client.history), "bad identity authorized")
        return dict(mode=mode, ready=False, paths_tried=len(lab.client.history) or 1)


async def classical_only(mode, alpn=ALPN):
    async with Lab() as lab:
        if mode=="tcp":
            from tcp_tls import TLSLink
            ctx=lab.identity.tcp(False,alpn)
            require(SSL._lib.SSL_CTX_set1_curves_list(ctx._context,b"X25519")==1,"test setup")
            r,w=await asyncio.open_connection("127.0.0.1",lab.gateways[0].number)
            try:
                link = TLSLink(r,w,ctx,alpn)
                link.tls.set_connect_state()
                link.tls.set_tlsext_host_name(b"gateway.test")
                while True:
                    try:
                        link.tls.do_handshake()
                        break
                    except SSL.WantReadError:
                        await link.feed()
            except (SSL.Error, PathError):
                require(lab.gateways[0].owner is None, "unexpected authentication")
            else:
                raise AssertionError("classical handshake accepted")
            finally:
                w.close()
                await w.wait_closed()
        else:
            class Classic(QuicConnectionProtocol):
                def __init__(self,*args,**kw):
                    super().__init__(*args,**kw)
                    init=self._quic._initialize
                    def classical(cid):
                        init(cid)
                        self._quic.tls._supported_groups=[tls.Group.X25519]
                    self._quic._initialize=classical
            config=lab.identity.quic(False, alpn=alpn)
            try:
                async with connect("127.0.0.1",lab.gateways[0].number,
                                   configuration=config,create_protocol=Classic):
                    raise AssertionError("classical QUIC accepted")
            except ConnectionError:
                require(lab.gateways[0].owner is None, "classical connection acquired gateway")
        require(lab.gateways[0].owner is None,"gateway authorized user")
        return dict(offered="X25519 only", transport=mode, alpn=alpn, accepted=False)


async def damaged_kem():
    async with Lab() as lab:
        original=tls.KeyExchange.complete
        changed=[]
        def corrupt(kex, peer):
            if kex.key_share[0]==tls.Group.X25519MLKEM768:
                changed.append(True)
                peer=bytes([peer[0]^1])+peer[1:]
            return original(kex,peer)
        with patch.object(tls.KeyExchange,"complete",corrupt):
            lab.start(((0,"udp"),),timeout=0.4)
            try:
                await asyncio.wait_for(asyncio.shield(lab.task),5)
            except (PathError, AuthError):
                require(lab.client.active is None, "corrupted KEM established a path")
            else:
                raise AssertionError("corrupt KEM accepted")
        require(bool(changed) and lab.gateways[0].owner is None, "fault not exercised")
        return dict(altered="one bit in ML-KEM ciphertext before decapsulation",
                    authorized=False)


async def replay(mode):
    async with Lab() as lab:
        port=lab.relays[0].port
        async with dial(mode,"127.0.0.1",port,"gateway.test",lab.identity,1) as first:
            old=proof(lab.identity.token,b"C",first.binding)
            await first.send(Kind.OPEN,old)
            k,_=await first.recv()
            require(k==Kind.ACCEPT,"first session")
        async with dial(mode,"127.0.0.1",port,"gateway.test",lab.identity,1) as second:
            require(second.binding!=first.binding,"reused channel binding")
            await second.send(Kind.OPEN,old)
            try:
                await second.recv()
            except PathError as exc:
                require("19457" not in str(exc), "distinctive close code")
            else:
                raise AssertionError("unauthorized peer received a frame")
        return dict(transport=mode, previous_open_rejected=True)


async def bad_profile():
    async with Lab() as lab:
        p=lab.profiles
        routes=[dict(ip="127.0.0.1",name="gateway.test",port=1,mode="tcp",alpn=ALPN)]
        now=int(time.time())
        current=issue(lab.signer,5,now+100,routes)
        p.install(current)
        changed=json.loads(current)
        changed["body"]=changed["body"].replace("gateway.test","another.test")
        bad=[json.dumps(changed).encode(), issue(lab.signer,6,now-301,routes),
             issue(lab.signer,4,now+200,routes),issue(lab.signer,5,now+300,routes)]
        for raw in bad:
            try:
                Profiles(p.key,p.cache).install(raw)
            except AuthError:
                continue
            raise AssertionError("invalid profile accepted")
        require(p.cache.read_bytes()==current,"valid cached version changed")
        return dict(tamper=True,expiry=True,rollback_after_reopen=True,version_conflict=True)


async def bad_frames():
    for head in (bytes.fromhex("01010030"), bytes.fromhex("02ff0000"),
                 bytes.fromhex("0203ffff"),bytes.fromhex("02010000")):
        try:
            parse_header(head)
        except ProtocolError:
            continue
        raise AssertionError("bad header accepted")
    async with Lab() as lab:
        async with dial("tcp","127.0.0.1",lab.relays[0].port,"gateway.test",lab.identity,1) as link:
            await link.send(Kind.OPEN,proof(lab.identity.token,b"C",link.binding))
            require((await link.recv())[0]==Kind.ACCEPT,"login")
            await link.send(Kind.PING,b"test-ready")
            require(await link.recv() == (Kind.PONG,b"test-ready"), "channel not ready")
            await link.send(Kind.IP,packet(client=False))
            try:
                await asyncio.wait_for(link.recv(),1)
            except PathError:
                require(link.reader.at_eof(), "expected gateway to close spoofed input")
            else:
                raise AssertionError("spoofed packet accepted")
        require(any(isinstance(e,ProtocolError) and "source or destination" in str(e)
                    for e in lab.gateways[0].errors),
                "gateway did not reject incorrect L3 source")
        # Truncated frame is delivered as a TLS record, then the TCP stream closes.
        async with dial("tcp","127.0.0.1",lab.relays[0].port,"gateway.test",lab.identity,1) as link:
            link.tls.send(bytes.fromhex("02010030aa"))
            await link.flush()
        async with asyncio.timeout(1):
            while not any(isinstance(e,PathError) for e in lab.gateways[0].errors):
                await asyncio.sleep(0.01)
        return dict(invalid_headers=4,spoof_rejected=True,truncated_frame=True)
