# SPDX-License-Identifier: MPL-2.0
"""Pinned aioquic 1.9.2 adapter and TLS exporter for channel-bound authentication."""
import hmac
import secrets
from OpenSSL import SSL
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from wire import MAX_PAD, SETTINGS

from aioquic import tls

LABEL = b"EXPORTER-Channel-Binding"


def proof(secret, role, binding, settings=b""):
    if len(binding) != 32 or len(secret) != 32:
        raise ValueError("invalid binding or credential size")
    return hmac.digest(secret, b"LIPT/2\x00" + role + binding + settings, "sha384")


def sign_key():
    return MLDSA65PrivateKey.generate()


def tls_context_group(ctx):
    if SSL._lib.SSL_CTX_set1_curves_list(ctx._context, b"X25519MLKEM768") != 1:
        raise RuntimeError("required hybrid group unavailable")


def build_proof(key, role, binding):
    padding = secrets.token_bytes(secrets.randbelow(MAX_PAD + 1))
    settings = SETTINGS if role == b"S" else b""
    return settings + proof(key, role, binding, settings + padding) + padding


def valid_proof(key, role, binding, payload):
    settings = SETTINGS if role == b"S" else b""
    n = len(settings)
    if not n+48 <= len(payload) <= n+48+MAX_PAD or payload[:n] != settings:
        return False
    expected = proof(key, role, binding, settings + payload[n+48:])
    return hmac.compare_digest(expected, payload[n:n+48])


def configure_quic(link):
    # aioquic supports the hybrid group, but exposes no public strict group allowlist
    # or TLS exporter. Wrap only this connection's initializer before its first flight.
    initialize = link._quic._initialize
    def initialize_pq(cid):
        initialize(cid)
        ctx = link._quic.tls
        ctx._supported_groups = [tls.Group.X25519MLKEM768]
        setup = ctx._setup_traffic_protection
        def setup_pq(direction, epoch, label):
            if epoch == tls.Epoch.ONE_RTT and label == b"s ap traffic":
                # At this point the transcript ends at server Finished (TLS 1.3 §7.5).
                schedule = ctx.key_schedule
                h = schedule.algorithm
                empty = schedule.hash_empty_value
                exporter = schedule.derive_secret(b"exp master")
                intermediate = tls.hkdf_expand_label(h, exporter, LABEL, empty, h.digest_size)
                link.binding = tls.hkdf_expand_label(h, intermediate, b"exporter", empty, 32)
            setup(direction, epoch, label)
        ctx._setup_traffic_protection = setup_pq
    link._quic._initialize = initialize_pq
