# SPDX-License-Identifier: MPL-2.0
"""Sign public relay metadata with the existing enrollment issuer."""
import base64
import ipaddress
import json
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

def sign_chains(issuer, base_body, chains):
    if not isinstance(chains, list) or not 1 <= len(chains) <= 8:
        raise ValueError("expected one to eight entry/exit pairs")
    body = dict(base_body, version=3, min_client_abi=2, chains=chains)
    return sign_body(issuer, body)

def sign_body(issuer, body):
    raw = json.dumps(body, separators=(",", ":"),sort_keys=True,allow_nan=False).encode("ascii")
    env = json.dumps(dict(body=raw.decode("ascii"), sig=base64.b64encode(
        issuer.sign(b"LIPT/2 profile\0" + raw)).decode("ascii"))).encode("ascii")
    if len(env)>32768:
        raise ValueError("profile exceeds 32 KiB")
    return env

def check_entries(chains, routes, exit_der, now):
    if not isinstance(chains,list) or not 1<=len(chains)<=8:
        raise ValueError("expected one to eight entry/exit pairs")
    def public_key(cert):
        return cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    exit_key=public_key(x509.load_der_x509_certificate(exit_der))
    expirations=[]
    for row in chains:
        if set(row)!={"entry","exit","cert","name"} or type(row["exit"]) is not int or not 0<=row["exit"]<len(routes):
            raise ValueError("invalid chain fields or exit index")
        host,port=row["entry"].rsplit(":",1)
        ip=ipaddress.IPv4Address(host)
        if (not ip.is_global or ip.is_multicast or ip in ipaddress.IPv4Network("192.0.0.0/24")
            or ip in ipaddress.IPv4Network("192.88.99.0/24") or host==routes[row["exit"]]["ip"] or not 1<=int(port)<=65535):
            raise ValueError("expected a distinct public entry and port")
        der=base64.b64decode(row["cert"],validate=True)
        cert=x509.load_der_x509_certificate(der)
        names=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if (public_key(cert)==exit_key or row["name"] not in names.get_values_for_type(x509.DNSName)
            or not cert.not_valid_before_utc.timestamp()<=now<cert.not_valid_after_utc.timestamp()):
            raise ValueError("invalid or non-independent entry identity")
        expirations.append(int(cert.not_valid_after_utc.timestamp()))
    return min(expirations)
