# SPDX-License-Identifier: MPL-2.0
"""Root-local administration of one systemd LIPT pool. No management network port."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time

def valid(value):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}",value):raise ValueError("invalid name")
    return value

def atomic(path,data,mode):
    from tempfile import NamedTemporaryFile
    with NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:tmp.unlink(missing_ok=True)
    fd=os.open(path.parent,os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def save(path,obj):atomic(path,(json.dumps(obj,sort_keys=True)+"\n").encode(),0o644)

def protect_state(state,reader_gid):
    # The unprivileged core needs to traverse this directory to read access.json.
    # Other local users should not be able to enumerate device labels or fingerprints.
    if state.is_symlink() or not state.is_dir():
        raise ValueError("invalid pool state directory")
    os.chown(state,-1,reader_gid)
    state.chmod(0o710)

def wait_ready(port,certificate,seconds=50):
    # Match the exact operator-pinned certificate before sending any application data.
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname=False
    ctx.verify_mode=ssl.CERT_NONE
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    deadline=time.monotonic()+seconds
    while True:
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=2) as raw:
                with ctx.wrap_socket(raw) as tls:
                    if tls.getpeercert(binary_form=True)!=certificate or tls.selected_alpn_protocol()!="h2":
                        raise ValueError("unexpected certificate or ALPN on pool port")
                    tls.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+bytes.fromhex("000000040000000000"))
                    with tls.makefile("rb") as reader:
                        header=reader.read(9)
                        if len(header)!=9 or header[3:]!=bytes.fromhex("040000000000"):
                            raise ValueError("missing initial HTTP/2 SETTINGS")
                        size=int.from_bytes(header[:3],"big")
                        if size>16384 or size%6 or len(reader.read(size))!=size:
                            raise ValueError("invalid initial HTTP/2 SETTINGS")
                    return
        except (ConnectionRefusedError,ConnectionResetError,TimeoutError) as err:
            if time.monotonic()>=deadline:
                raise RuntimeError("pool failed the local TLS/H2 readiness check; inspect the systemd journal") from err
            time.sleep(.25)

def install(state,unit,port,raw,reader_gid):
    if not isinstance(port,int) or not 1024<=port<=65535 or len(raw)>262144:raise ValueError("invalid port or credential size")
    cfg=json.loads(raw); tokens=cfg["tokens"];gw=cfg["gateway"]
    if gw["role"]!="gateway" or not gw["internet"] or not gw["public_h2"]:raise ValueError("invalid exit")
    if len(set(tokens))!=len(tokens) or not 1<=len(tokens)<=16:raise ValueError("invalid capacity")
    decoded=[base64.b64decode(t,validate=True) for t in tokens]
    if any(len(k)!=32 for k in decoded) or len(set(decoded))!=len(decoded):raise ValueError("invalid or duplicate device key")
    certificate=base64.b64decode(gw["cert"],validate=True)
    settings=dict(port=port,credential_sha256=hashlib.sha256(json.dumps(cfg,sort_keys=True,separators=(",",":")).encode()).hexdigest(),keys=[hashlib.sha256(k).hexdigest() for k in decoded])
    runtime=Path(__file__).resolve().parent
    if not re.fullmatch(r"[/A-Za-z0-9._-]+",str(runtime)):raise ValueError("use a service path without spaces")
    text=(f"[Unit]\nDescription=LIPT device pool {state.name}\nAfter=network-online.target\nWants=network-online.target\n"
          f"[Service]\nLoadCredentialEncrypted=startup:{state}/startup.cred\n"
          f"ExecStart=/usr/bin/python3 -B {runtime}/runner.py {state}\n"
          "Restart=on-failure\nRestartSec=3\nLimitCORE=0\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n"
          "KillMode=control-group\n[Install]\nWantedBy=multi-user.target\n").encode()
    if unit.exists() and unit.read_bytes()!=text:raise ValueError("existing service definition differs")
    if state.exists():
        if json.loads((state/"settings.json").read_bytes())!=settings:raise ValueError("existing pool differs")
        protect_state(state,reader_gid)
    else:
        if subprocess.check_output(["ss","-H","-ltn","sport","=",":"+str(port)]).strip():raise ValueError("port occupied")
        with tempfile.TemporaryDirectory(dir=state.parent) as tmp:
            d=Path(tmp)/"pool";d.mkdir(mode=0o755)
            encrypted=subprocess.run(["systemd-creds","encrypt","--with-key=host","--name=startup","-","-"],input=raw,stdout=-1,check=True)
            atomic(d/"startup.cred",encrypted.stdout,0o600);save(d/"settings.json",settings)
            save(d/"access.json",dict(version=1,enabled=[],retired=[],assignments={}))
            protect_state(d,reader_gid)
            d.rename(state)
    atomic(unit,text,0o644)
    subprocess.run(["systemctl","daemon-reload"],check=True)
    subprocess.run(["systemctl","enable","--now",unit.name],check=True)
    wait_ready(port,certificate)
    subprocess.run(["systemctl","is-active","--quiet",unit.name],check=True)
    subprocess.run(["systemctl","is-enabled","--quiet",unit.name],check=True)

def access(state,action,name):
    snap=json.loads((state/"access.json").read_bytes())
    keys=json.loads((state/"settings.json").read_bytes())["keys"]
    assigned=snap["assignments"]
    enabled,retired=set(snap["enabled"]),set(snap["retired"])
    if (snap["version"]!=1 or enabled & retired or len(set(assigned.values()))!=len(assigned)
            or set(assigned.values())!=enabled|retired or not (enabled|retired)<=set(keys)):
        raise ValueError("inconsistent device access file; verify the authoritative ACL before updating it")
    if action=="status":return {"capacity":len(keys),"devices":{n:("enabled" if k in snap["enabled"] else "retired") for n,k in assigned.items()}}
    valid(name)
    if action=="grant":
        if name not in assigned:
            key=next((k for k in keys if k not in assigned.values()),None)
            if key is None:raise ValueError("pool capacity exhausted")
            assigned[name]=key
        key=assigned[name]
        if key in snap["retired"]:raise ValueError("revoked credential cannot be reissued")
        if key not in snap["enabled"]:snap["enabled"].append(key)
    elif action=="revoke":
        if name not in assigned:raise ValueError("unknown device")
        key=assigned[name]
        if key in snap["enabled"]:snap["enabled"].remove(key)
        if key not in snap["retired"]:snap["retired"].append(key)
    else:
        raise ValueError("unknown device operation")
    save(state/"access.json",snap)
    return dict(device=name,key_id=key,action=action)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("action",choices=["install","grant","revoke","status"])
    parser.add_argument("pool",type=valid);parser.add_argument("--device");parser.add_argument("--port",type=int)
    a=parser.parse_args()
    if os.getuid()!=0:parser.error("root required")
    state=Path("/var/lib")/("lipt-pool-"+a.pool);unit=Path("/etc/systemd/system")/(state.name+".service")
    with (Path("/run")/(state.name+".lock")).open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        reader_gid=pwd.getpwnam("nobody").pw_gid
        if a.action=="install":install(state,unit,a.port,sys.stdin.buffer.read(262145),reader_gid)
        else:
            if a.action!="status" and not a.device:parser.error("--device required")
            if a.action!="status":protect_state(state,reader_gid)
            print(json.dumps(access(state,a.action,a.device)))
if __name__=="__main__":main()
