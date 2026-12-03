# SPDX-License-Identifier: MPL-2.0
"""Issue device enrollments on the operator Mac. Private material stays in Keychain or pipes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from ipaddress import IPv4Address
from secrets import token_bytes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here.parent/"lipt-laptop/server"),str(here.parent/"lipt-android")]
from provision import b64,tls_identity,dns_name,vault,checked
from chain_profile import sign_body
from seal import seal

def account(pool):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,20}",pool):raise ValueError("invalid pool name")
    return "device-pool-"+pool

def read(pool):
    return json.loads(checked(vault("read",account(pool))))

def create(pool,host,port,tls,capacity):
    if not 1024<=port<=65535 or not 1<=capacity<=16:raise ValueError("invalid port or capacity")
    host=str(IPv4Address(host));tls=dns_name(tls)
    key=account(pool);existing=vault("exists",key)
    if existing.returncode==0:raise ValueError("pool already exists in Keychain")
    if existing.returncode!=44:checked(existing)
    identity=tls_identity(tls,95)
    issuer=MLDSA65PrivateKey.generate()
    body=dict(version=2,generation=1,expires=int(time.time())+90*86400,
              routes=[dict(ip=host,port=port,name=tls,mode="tcp",alpn="h2")])
    common=dict(cert=identity["cert"],issuer=b64(issuer.public_key().public_bytes_raw()),
                profile=b64(sign_body(issuer,body)),public_h2=True,internet=True,timeout_ms=10000,heartbeat_ms=5000)
    bundle=dict(common=common,key=identity["key"],tokens=[b64(token_bytes(32)) for _ in range(capacity)],
                signer=b64(issuer.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())))
    checked(vault("create",key,json.dumps(bundle).encode()))

def client(pool,key_id):
    b=read(pool)
    for t in b["tokens"]:
        if hashlib.sha256(base64.b64decode(t)).hexdigest()==key_id:
            return dict(b["common"],role="client",token=t,utun=True,packet_fd=3)
    raise ValueError("key ID does not belong to this pool")

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="action",required=True)
    new=sub.add_parser("create");new.add_argument("pool");new.add_argument("host");new.add_argument("port",type=int)
    new.add_argument("tls_name");new.add_argument("--capacity",type=int,default=4)
    server=sub.add_parser("server");server.add_argument("pool")
    dev=sub.add_parser("client");dev.add_argument("pool");dev.add_argument("key_id")
    dev.add_argument("--android-key",type=Path);dev.add_argument("--out",type=Path)
    dev.add_argument("--mac-keychain", action="store_true", help="enroll this Mac only if it has no existing client credential")
    a=parser.parse_args()
    if a.action=="create":return create(a.pool,a.host,a.port,a.tls_name,a.capacity)
    if a.action=="server":
        b=read(a.pool)
        # There is no shared device token or single-client fallback in pool mode.
        payload=dict(gateway=dict(b["common"],key=b["key"],token="",packet_fd=-1,role="gateway"),tokens=b["tokens"])
    else:
        payload=client(a.pool,a.key_id)
        if a.mac_keychain:
            if a.android_key or a.out:parser.error("--mac-keychain is a separate enrollment target")
            # Use SecItemAdd so an existing personal enrollment survives retries.
            helper=here.parent/"lipt-laptop/dist/operator/lipt-device-vault"
            checked(subprocess.run([str(helper),"create","client"],input=json.dumps(payload).encode(),capture_output=True))
            return
        if a.android_key or a.out:
            if not (a.android_key and a.out):parser.error("both --android-key and --out are required")
            data=seal(a.android_key.read_bytes(),payload)
            with a.out.open("xb") as f:f.write(data)
            return
    import stat
    if not stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode):parser.error("private descriptor requires a pipe")
    sys.stdout.buffer.write(json.dumps(payload).encode())
if __name__=="__main__":main()
