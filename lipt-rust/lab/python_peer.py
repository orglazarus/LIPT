# SPDX-License-Identifier: MPL-2.0
"""Process adapter for the unchanged Python reference engine. Private inputs use stdin."""
import asyncio
import base64
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"lipt"))
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from identity import Identity
from ports import TunFD
from profiles import Profiles
from session import Client, Gateway


async def main():
    c=json.load(sys.stdin)
    dec=base64.b64decode
    ident=Identity.__new__(Identity)
    ident.token=dec(c["token"])
    ident.cert=x509.load_der_x509_certificate(dec(c["cert"]))
    ident.pem=ident.cert.public_bytes(serialization.Encoding.PEM)
    port=TunFD(c["packet_fd"])
    with tempfile.TemporaryDirectory() as tmp:
        profiles=Profiles(MLDSA65PublicKey.from_public_bytes(dec(c["issuer"])),Path(tmp)/"profile")
        signed=dec(c["profile"])
        profiles.install(signed)
        if c["role"]=="gateway":
            ident.key=serialization.load_der_private_key(dec(c["key"]),None)
            gw=await Gateway(ident,port).start()
            gw.profile_bytes=signed
            print(json.dumps({"event":"listening","port":gw.number}),flush=True)
            try:
                await asyncio.Event().wait()
            finally:
                await gw.close()
        else:
            class Reporter(Client):
                def log(self,event,i,detail=""):
                    super().log(event,i,detail)
                    if event=="ready":
                        print(json.dumps({"event":"ready","route":i}),flush=True)

            client=Reporter(ident,port,profiles.endpoints(),timeout=c["timeout_ms"]/1000,
                          heartbeat=c["heartbeat_ms"]/1000)
            await client.run()


if __name__=="__main__":
    asyncio.run(main())
