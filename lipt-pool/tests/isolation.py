# SPDX-License-Identifier: MPL-2.0
"""Integration test: two unmodified H2 clients, overlapping addresses, one listener."""
import asyncio,base64,json,os,socket,struct,sys,tempfile,time
from pathlib import Path
from contextlib import AsyncExitStack
from hashlib import sha256
root=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(root/"lipt"),str(root/"lipt-laptop/server"),str(root/"lipt-pool")]
from admin import wait_ready
from provision import tls_identity,b64
from chain_profile import sign_body
from wire import checksum
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

def packet(version,tag,up):
    af=socket.AF_INET if version==4 else socket.AF_INET6
    client,remote=("192.0.2.1","1.1.1.1") if version==4 else ("fd3a::1","2606:4700:4700::1111")
    src,dst=[socket.inet_pton(af,a) for a in ((client,remote) if up else (remote,client))]
    udp=struct.pack("!HHHH",41000,41001,8+len(tag),0)+tag
    pseudo=src+dst+(struct.pack("!BBH",0,17,len(udp)) if version==4 else struct.pack("!I3xB",len(udp),17))
    udp=udp[:6]+struct.pack("!H",checksum(pseudo+udp) or 65535)+udp[8:]
    if version==6:return struct.pack("!IHBB16s16s",6<<28,len(udp),17,64,src,dst)+udp
    ip=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(udp),0,0x4000,64,17,0,src,dst)
    return ip[:10]+struct.pack("!H",checksum(ip))+ip[12:]+udp

async def main(binary):
    loop=asyncio.get_running_loop()
    async with AsyncExitStack() as stack:
        temp=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        def pair():
            a,b=socket.socketpair(type=socket.SOCK_DGRAM);stack.callback(a.close);stack.callback(b.close);b.setblocking(False)
            return a,b
        paths=[pair(),pair()];clients=[pair(),pair()]
        keys=[os.urandom(32) for _ in paths];ids=[sha256(k).hexdigest() for k in keys]
        access=temp/"access.json"
        def acl(indices,retired=()):
            tmp=temp/"next";tmp.write_text(json.dumps(dict(version=1,enabled=[ids[i] for i in indices],retired=[ids[i] for i in retired])))
            tmp.replace(access)
        acl([0])
        tls=tls_identity("vpn.test",1);signer=MLDSA65PrivateKey.generate()
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1",0));port=reserve.getsockname()[1]
        body=dict(version=2,generation=1,expires=int(time.time())+600,routes=[dict(ip="127.0.0.1",port=port,name="vpn.test",mode="tcp",alpn="h2")])
        common=dict(public_h2=True,internet=True,cert=tls["cert"],issuer=b64(signer.public_key().public_bytes_raw()),profile=b64(sign_body(signer,body)),timeout_ms=1500)
        async def start(args,obj,fds):
            proc=await asyncio.create_subprocess_exec(binary,*args,stdin=-1,stdout=-1,stderr=asyncio.subprocess.DEVNULL,pass_fds=fds)
            async def close():
                if proc.returncode is None:proc.terminate()
                await proc.wait()
            stack.push_async_callback(close)
            proc.stdin.write(json.dumps(obj).encode());await proc.stdin.drain();proc.stdin.close()
            events=[]
            async def read():
                async for line in proc.stdout:
                    events.append(json.loads(line))
            reader=asyncio.create_task(read());stack.callback(reader.cancel)
            return proc,events
        startup=dict(gateway=dict(common,role="gateway",packet_fd=-1,listen=f"127.0.0.1:{port}",key=tls["key"],token=""),
                     access_file=str(access),slots=[dict(token=b64(k),packet_fd=p[0].fileno()) for k,p in zip(keys,paths)])
        async def gateway():
            g,e=await start(["multi-gateway"],startup,[p[0].fileno() for p in paths]);await wait(e,"listening");return g
        async def wait(events,event):
            async with asyncio.timeout(12):
                while not any(e.get("event")==event for e in events):await asyncio.sleep(.025)
        async def launch(i,key=None):
            fd=clients[i][0].fileno()
            return await start([],dict(common,role="client",packet_fd=fd,token=b64(key or keys[i])),[fd])
        async def exchange(i,ver):
            tag=os.urandom(32);a=packet(ver,tag,True);b=packet(ver,tag,False)
            async with asyncio.timeout(2):
                await loop.sock_sendall(clients[i][1],a);assert await loop.sock_recv(paths[i][1],1400)==a
                await loop.sock_sendall(paths[i][1],b);assert await loop.sock_recv(clients[i][1],1400)==b
        server=await gateway()
        await asyncio.to_thread(wait_ready,port,base64.b64decode(tls["cert"]),3)
        try:
            await asyncio.to_thread(wait_ready,port,b"other certificate",3)
        except ValueError as exc:
            assert "unexpected certificate" in str(exc)
        else:
            raise AssertionError("readiness accepted a different pin")
        mac,me=await launch(0);await wait(me,"ready")
        phone,pe=await launch(1);await asyncio.sleep(.45)
        assert not any(e.get("event")=="ready" for e in pe)
        acl([0,1]);await wait(pe,"ready")
        for ver in (4,6):await asyncio.gather(exchange(0,ver),exchange(1,ver))
        acl([0],[1]);await wait(pe,"reconnecting")
        for _ in range(6):await exchange(0,4);await asyncio.sleep(.12)
        _,again=await launch(1);_,unknown=await launch(1,os.urandom(32))
        await asyncio.sleep(.6)
        assert not any(e.get("event")=="ready" for e in again+unknown)
        assert [e["event"] for e in me].count("ready")==1 and not any(e["event"]=="reconnecting" for e in me)
        # A stale grant cannot resurrect a retired key in the running process.
        acl([0,1]);await asyncio.sleep(1.3);assert not any(e["event"]=="ready" for e in again)
        acl([0],[1]);server.terminate();await server.wait();await gateway()
        await asyncio.sleep(3);assert not any(e["event"]=="ready" for e in again+unknown)
        await exchange(0,6)
        access.unlink();await asyncio.sleep(.25)
        assert sum(e["event"]=="reconnecting" for e in me)>=2
        print("PASS: live grant, concurrent IPv4/IPv6 isolation, revoke, fresh and unknown keys, survivor session, restart and missing ACL")
if __name__=="__main__":asyncio.run(main(sys.argv[1]))
