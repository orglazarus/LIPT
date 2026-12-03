# SPDX-License-Identifier: MPL-2.0
"""Peer interoperability and failure assertions; all socket destinations are local."""
import argparse
import asyncio
import json
from pathlib import Path
from bench import Peers, Fault, packet
from wire import Kind
from pq import build_proof
from transport import dial
from refresh import fetch_profile
from session import Endpoint
from tcp_tls import TLSLink
from OpenSSL import SSL
from aioquic import tls
from aioquic.asyncio import connect,QuicConnectionProtocol


async def classical(peer,mode,alpn):
    port=peer.relay.target
    if mode=="tcp":
        ctx=peer.identity.tcp(False,alpn)
        assert SSL._lib.SSL_CTX_set1_curves_list(ctx._context,b"X25519")==1
        reader,writer=await asyncio.open_connection("127.0.0.1",port)
        try:
            link=TLSLink(reader,writer,ctx,alpn)
            link.tls.set_connect_state()
            link.tls.set_tlsext_host_name(b"gateway.test")
            while True:
                try:
                    link.tls.do_handshake()
                    raise AssertionError("classical TLS completed")
                except SSL.WantReadError:
                    await link.feed()
        except (SSL.Error,ConnectionError):
            return
        finally:
            writer.close()
            await writer.wait_closed()
    else:
        class Classic(QuicConnectionProtocol):
            def __init__(self,*args,**kwargs):
                super().__init__(*args,**kwargs)
                initialize=self._quic._initialize
                def init(cid):
                    initialize(cid)
                    self._quic.tls._supported_groups=[tls.Group.X25519]
                self._quic._initialize=init
        try:
            async with connect("127.0.0.1",port,configuration=peer.identity.quic(False,alpn=alpn),
                               create_protocol=Classic):
                raise AssertionError("classical QUIC completed")
        except ConnectionError:
            return


async def exchange(p):
    async with asyncio.timeout(3):
        for version,payload in ((4,76),(6,1232)):
            up=packet(payload,version)
            down=packet(payload,version,client=False)
            await p.user.send(up)
            assert await p.targets[0].recv()==up
            await p.targets[0].send(down)
            assert await p.user.recv()==down


async def verify(binary,client,server,fault,mode,alpn):
    async with Peers(binary,client,server,mode,alpn,fault) as p:
        if fault in ("wrong-name","secret","signature"):
            async with asyncio.timeout(5):
                assert await p.proc.stdout.read()==b""
                assert await p.proc.wait()!=0
            return {"ready":False,"exit":p.proc.returncode}
        await p.ready()
        await exchange(p)
        if fault=="classical":
            await classical(p,mode,alpn)
            await exchange(p)
            return {"only_x25519_rejected":True,"authenticated_session_alive":True}
        if fault=="fetch":
            endpoint=Endpoint("127.0.0.1",p.relay.target,"gateway.test",mode,alpn)
            received=await fetch_profile(p.identity,[endpoint])
            assert received==p.raw
            await exchange(p)
            return {"profile_bytes":len(received),"authenticated_session_alive":True}
        if fault=="late":
            p.relay.fault=Fault(directions={("udp","up")})
            assert await p.event(p.proc)=={"event":"ready","route":1}
            await exchange(p)
        if fault=="replay":
            # Two authenticated TLS channels; only the first proof belongs to its exporter.
            port=p.relay.target
            async with dial(mode,"127.0.0.1",port,"gateway.test",p.identity,2,alpn) as first:
                old=build_proof(p.identity.token,b"C",first.binding)
                await first.send(Kind.OPEN,old)
                assert (await first.recv())[0]==Kind.ACCEPT
            async with dial(mode,"127.0.0.1",port,"gateway.test",p.identity,2,alpn) as second:
                assert first.binding!=second.binding
                await second.send(Kind.OPEN,old)
                try:
                    await asyncio.wait_for(second.recv(),2)
                except (ConnectionError,EOFError):
                    await exchange(p)
                else:
                    raise AssertionError("replay got a protocol response")
        return {"bidirectional":True,"ipv6_mtu":1280}


async def run(args):
    rows=[]
    for client,server in (("rust","python"),("python","rust")):
        tests=[("mtu","udp","lipt/2"),("fallback","udp","h3"),("late","udp","lipt/2"),
               ("wrong-name","udp","lipt/2"),("wrong-name","tcp","h2"),
               ("secret","udp","lipt/2"),("signature","tcp","h2")]
        if client=="rust":
            tests += [("refresh",m,a) for m,a in (("tcp","lipt/2"),("udp","lipt/2"),("tcp","h2"),("udp","h3"))]
        else:
            tests += [("replay","udp","lipt/2"),("replay","tcp","h2")]
            tests += [("classical",m,a) for m,a in (("tcp","lipt/2"),("udp","lipt/2"),("tcp","h2"),("udp","h3"))]
            tests += [("fetch",m,a) for m,a in (("tcp","lipt/2"),("udp","lipt/2"),("tcp","h2"),("udp","h3"))]
        for fault,mode,alpn in tests:
            row=dict(client=client,gateway=server,case=fault,mode=mode,alpn=alpn)
            try:
                async with asyncio.timeout(16):
                    row["result"]=await verify(args.binary,client,server,fault,mode,alpn)
                row["passed"]=True
            except Exception as exc:
                row.update(passed=False,error=f"{type(exc).__name__}: {exc}")
            rows.append(row)
            print(client,server,fault,alpn,row["passed"],row.get("error",""),flush=True)
            Path(args.json).write_text(json.dumps(rows,indent=2)+"\n")
    return int(not all(r["passed"] for r in rows))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True)
    parser.add_argument("--json",required=True)
    raise SystemExit(asyncio.run(run(parser.parse_args())))
