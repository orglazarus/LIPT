# SPDX-License-Identifier: MPL-2.0
"""Encrypt a mobile enrollment for one device. The client descriptor is read from stdin."""
import argparse
import json
import os
import sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal(device_der, credentials):
    key = serialization.load_der_public_key(device_der)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
        raise ValueError("Expected the Android client's RSA-3072 public key")
    data = {"version": 1, **{k: credentials[k] for k in ("cert", "issuer", "token", "profile")}}
    encoded = json.dumps(data, separators=(",", ":")).encode()
    if len(encoded) > 131072:
        raise ValueError("Enrollment too large")
    aes = AESGCM.generate_key(256)
    wrapped = key.encrypt(aes, padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA256(), None))
    nonce = os.urandom(12)
    return b"LMB1" + wrapped + nonce + AESGCM(aes).encrypt(nonce, encoded, b"LMB1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device_public_key", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(262145)
    if len(raw) > 262144:
        parser.error("Input too large")
    envelope = seal(args.device_public_key.read_bytes(), json.loads(raw))
    with args.output.open("xb") as file:
        file.write(envelope)
