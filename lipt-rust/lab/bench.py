# SPDX-License-Identifier: MPL-2.0
"""Use checks.bulk unchanged, including its Python packet generator and timing, for each pair."""
import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import platform
import sys
import time
from contextlib import AsyncExitStack
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"lipt"))
import checks
from cryptography.hazmat.primitives import serialization as ser
from identity import Identity
from impairment import Relay, Fault
from packets import packet
from ports import PacketSocket
from pq import sign_key
from profiles import issue


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


class Peers:
    def __init__(self,binary,client,server,mode,alpn,fault=None):
        self.binary,self.client,self.server=binary,client,server
        self.mode,self.alpn,self.fault=mode,alpn,fault
        self.stack=AsyncExitStack()
        self.identity=Identity()
        self.signer=sign_key()

    def pair(self):
        pair=PacketSocket.pair()
        for port in pair:
            self.stack.callback(port.close)
        return pair

    async def spawn(self,engine,config,port):
        cmd=[self.binary] if engine=="rust" else [sys.executable,"-B",str(HERE/"python_peer.py")]
        fd=port.sock.fileno()
        cfg=dict(config,packet_fd=fd)
        proc=await asyncio.create_subprocess_exec(*cmd,stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,pass_fds=(fd,))
        async def stop():
            if proc.returncode is None:
                proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(),2)
            except TimeoutError:
                proc.kill()
                await proc.wait()
        self.stack.push_async_callback(stop)
        proc.stdin.write(json.dumps(cfg).encode())
        await proc.stdin.drain()
        proc.stdin.close()
        return proc

    async def event(self,proc):
        async with asyncio.timeout(12):
            line=await proc.stdout.readline()
            if not line:
                raise RuntimeError((await proc.stderr.read()).decode()[-1800:] or "peer stopped")
            return json.loads(line)

    async def __aenter__(self):
        try:
            relay=await Relay(0).start()
            self.relay=relay
            self.stack.push_async_callback(relay.close)
            dev,self.user=self.pair()
            dst,target=self.pair()
            self.targets=[target]
            routes=[dict(ip="127.0.0.1",port=relay.port,name="gateway.test",mode=self.mode,alpn=self.alpn)]
            if self.fault in ("fallback","late"):
                routes.append(dict(routes[0],mode="tcp",alpn="h2"))
            if self.fault=="fallback":
                relay.fault=Fault(blocked={"udp"})
            if self.fault=="mtu":
                relay.fault=Fault(mtu=1232)
            if self.fault=="wrong-name":
                routes.append(dict(routes[0]))
                routes[0]["name"]="other.test"
            self.raw=issue(self.signer,2,int(time.time())+3600,routes)
            common=dict(cert=b64(self.identity.cert.public_bytes(ser.Encoding.DER)),
                        issuer=b64(self.signer.public_key().public_bytes_raw()),
                        token=b64(self.identity.token),profile=b64(self.raw),
                        timeout_ms=550 if self.fault=="fallback" else 1000,heartbeat_ms=150)
            key=self.identity.key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())
            gateway=await self.spawn(self.server,dict(common,role="gateway",listen="127.0.0.1:0",key=b64(key)),dst)
            msg=await self.event(gateway)
            if msg["event"]!="listening":
                raise RuntimeError("gateway startup")
            relay.target=msg["port"]
            self.gateway=gateway
            client_cfg=dict(common,role="client")
            if self.fault=="secret":
                client_cfg["token"]=b64(os.urandom(32))
            if self.fault=="signature":
                client_cfg["issuer"]=b64(sign_key().public_key().public_bytes_raw())
            if self.fault=="refresh":
                client_cfg["profile"]=b64(issue(self.signer,1,int(time.time())-400,routes))
            self.proc=await self.spawn(self.client,client_cfg,dev)
            return self
        except BaseException:
            await self.stack.aclose()
            raise

    async def __aexit__(self,*args):
        await self.stack.aclose()

    def start(self,paths):
        if paths!=((0,self.mode,self.alpn),):
            raise ValueError("test path mismatch")

    async def ready(self):
        msg=await self.event(self.proc)
        if msg!={"event":"ready","route":int(self.fault=="fallback")}:
            raise AssertionError(msg)


async def run(args):
    suites={"quic":("udp","lipt/2"),"tcp":("tcp","lipt/2"),"h2":("tcp","h2"),"h3":("udp","h3")}
    pairs=[p.split("-") for p in (args.pair or ["python-python","rust-python","python-rust","rust-rust"])]
    rows=[]
    for run in range(args.repeats):
        for label in args.carrier or suites:
            mode,alpn=suites[label]
            for client,server in (pairs if run%2==0 else pairs[::-1]):
                row=dict(client=client,gateway=server,carrier=label,run=run+1)
                def factory():
                    return Peers(args.binary,client,server,mode,alpn)
                try:
                    with patch.object(checks,"Lab",factory):
                        async with asyncio.timeout(args.seconds+16):
                            row["observation"]=await checks.bulk(mode,args.seconds,alpn)
                    row["pass"]=True
                except Exception as exc:
                    row.update(error=f"{type(exc).__name__}: {exc}",pass_=False)
                    row["pass"]=row.pop("pass_")
                rows.append(row)
                print(client,server,label,"ok" if row["pass"] else row["error"],flush=True)
                Path(args.json).write_text(json.dumps(dict(host=platform.platform(),python=platform.python_version(),
                    seconds=args.seconds,results=rows),indent=2)+"\n")
    return int(not all(r["pass"] for r in rows))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True)
    parser.add_argument("--json",required=True)
    parser.add_argument("--seconds",type=float,default=30)
    parser.add_argument("--repeats",type=int,default=1)
    parser.add_argument("--pair",action="append",choices=["python-python","rust-python","python-rust","rust-rust"])
    parser.add_argument("--carrier",action="append",choices=["quic","tcp","h2","h3"])
    raise SystemExit(asyncio.run(run(parser.parse_args())))
