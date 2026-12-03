# SPDX-License-Identifier: MPL-2.0
"""One-run lab identity. Private material exists only in memory during the run."""
import os
from OpenSSL import SSL, crypto
from aioquic.tls import CipherSuite
from datetime import datetime, timedelta, timezone

from aioquic.quic.configuration import QuicConfiguration
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from wire import ALPN, CARRIERS
from pq import tls_context_group


class Identity:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gateway.test")])
        now = datetime.now(timezone.utc)
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - timedelta(minutes=1))
                     .not_valid_after(now + timedelta(hours=2))
                     .add_extension(x509.SubjectAlternativeName([x509.DNSName("gateway.test")]), False)
                     .sign(self.key, hashes.SHA256()))
        self.pem = self.cert.public_bytes(serialization.Encoding.PEM)
        self.token = os.urandom(32)

    def tcp(self, server, alpn=ALPN):
        ctx = SSL.Context(SSL.TLS_SERVER_METHOD if server else SSL.TLS_CLIENT_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
        ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
        ctx.set_session_cache_mode(SSL.SESS_CACHE_OFF)
        ctx.set_options(SSL.OP_NO_TICKET)
        ctx.set_tls13_ciphersuites(b"TLS_AES_256_GCM_SHA384")
        tls_context_group(ctx)
        if server:
            ctx.use_certificate(self.cert)
            ctx.use_privatekey(self.key)
            def choose(connection, offers):
                for protocol in CARRIERS["tcp"]:
                    if protocol.encode() in offers:
                        return protocol.encode()
                return SSL.NO_OVERLAPPING_PROTOCOLS
            ctx.set_alpn_select_callback(choose)
        else:
            ctx.get_cert_store().add_cert(crypto.X509.from_cryptography(self.cert))
            ctx.set_verify(SSL.VERIFY_PEER, lambda c, cert, err, depth, valid: valid)
            ctx.set_alpn_protos([alpn.encode()])
        return ctx

    def quic(self, server, name="gateway.test", alpn=ALPN):
        return QuicConfiguration(is_client=not server, alpn_protocols=list(CARRIERS["udp"]) if server else [alpn],
                                 server_name=None if server else name,
                                 certificate=self.cert if server else None,
                                 private_key=self.key if server else None,
                                 cadata=None if server else self.pem,
                                 cipher_suites=[CipherSuite.AES_256_GCM_SHA384],
                                 max_datagram_size=1200, max_datagram_frame_size=1200,
                                 idle_timeout=5, max_stream_data=16384)
