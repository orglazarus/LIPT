# SPDX-License-Identifier: MPL-2.0
"""Provision personal gateway processes from this Mac's Keychain through the pinned SSH agent."""
from pathlib import Path
import base64, json, re, subprocess, sys, time

from datetime import datetime, timedelta, timezone
from secrets import token_bytes
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from chain_profile import sign_body

VAULT=Path(__file__).resolve().parents[1]/"dist/operator/lipt-operator-vault"

def b64(data):
    return base64.b64encode(data).decode("ascii")

def dns_name(value):
    if not value:
        raise ValueError("fresh enrollment requires --tls-name with a DNS name you control")
    labels = value.lower().split(".")
    if (len(labels) < 2 or len(value) > 253 or not value.isascii() or labels[-1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", l) for l in labels)):
        raise ValueError("expected an ASCII DNS hostname (use A-labels for IDNs)")
    return ".".join(labels)

def enrolled_name(identity, requested=None):
    cert = x509.load_der_x509_certificate(base64.b64decode(identity["cert"], validate=True))
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    labels = names.get_values_for_type(x509.DNSName)
    if len(labels) != 1:
        raise ValueError("enrollment must contain one DNS subject alternative name")
    if requested is not None and dns_name(requested) != labels[0]:
        raise ValueError("TLS name differs from existing enrollment; certificate rotation is required")
    return labels[0]

def tls_identity(name, days):
    name = dns_name(name)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name if len(name)<=64 else name.split(".")[0])])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .sign(key,hashes.SHA256()))
    return dict(cert=b64(cert.public_bytes(ser.Encoding.DER)),
                key=b64(key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())))

def vault(action,account,data=None):
    helper = VAULT.with_name("lipt-device-vault") if account.startswith("device-") else VAULT
    return subprocess.run([str(helper),action,account],input=data,capture_output=True)
def checked(p):
    if p.returncode:raise RuntimeError(f"credential operation failed (status {p.returncode}): "+p.stderr.decode()[:180])
    return p.stdout
def credentials(endpoints=None, tls_name=None, create=True, device=None):
    if device is not None and not re.fullmatch(r"[a-z][a-z0-9-]{0,30}",device):
        raise ValueError("invalid device identity")
    account="device-"+device if device else "gateway"
    existing=vault("exists",account)
    if existing.returncode==0:
        bundle=json.loads(checked(vault("read",account)))
        enrolled_name(bundle["client"], tls_name)
    elif existing.returncode==44:
        if not create:
            raise ValueError("existing exit enrollment required on this Mac")
        name=dns_name(tls_name)
        if not endpoints:
            raise ValueError("fresh enrollment requires explicit exit endpoints")
        tls=tls_identity(name,95)
        signer=MLDSA65PrivateKey.generate()
        routes=[dict(ip=host,port=port,name=name,mode="tcp",alpn="h2") for host,port in endpoints]
        body=dict(version=2,generation=1,expires=int(time.time())+90*86400,routes=routes)
        cfg=dict(public_h2=True,internet=True,cert=tls["cert"],token=b64(token_bytes(32)),
                 issuer=b64(signer.public_key().public_bytes_raw()), profile=b64(sign_body(signer,body)),
                 timeout_ms=2500,heartbeat_ms=5000)
        bundle=dict(client=dict(cfg,role="client",utun=True,packet_fd=3),server=dict(cfg,role="gateway",key=tls["key"]),
                    signing_key=b64(signer.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())))
        checked(vault("create",account,json.dumps(bundle).encode()))
    else: checked(existing)
    if device:
        return bundle
    c=vault("exists","client")
    if c.returncode==44:checked(vault("create","client",json.dumps(bundle["client"]).encode()))
    elif c.returncode==0:
        if json.loads(checked(vault("read","client")))!=bundle["client"]:raise RuntimeError("client profile differs from gateway provisioning")
    else:checked(c)
    return bundle
if __name__=="__main__":
    data=credentials()
    if len(sys.argv)>1: subprocess.run(sys.argv[1:],input=json.dumps(data["server"]).encode(),check=True)
    print("Personal profile is in Keychain; no secret written to disk.")
