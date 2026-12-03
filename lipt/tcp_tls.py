# SPDX-License-Identifier: MPL-2.0
"""TLS 1.3 via OpenSSL MemoryBIO, with a strict X25519MLKEM768 allowlist."""
import asyncio
from OpenSSL import SSL
from service_identity.pyopenssl import verify_hostname
from service_identity.exceptions import CertificateError, VerificationError

from pq import LABEL
from write_queue import WriteQueue
from http_carriers import H2Body
from wire import ALPN, CARRIERS, HEADER, AuthError, PathError, ProtocolError, encode, parse_header


class TLSLink:
    def __init__(self, reader, writer, ctx, alpn=ALPN):
        self.reader, self.writer = reader, writer
        self.tls = SSL.Connection(ctx, None)
        self.alpn, self.http = alpn, None
        self.output = WriteQueue(self.write_frame)
        self.writer.transport.set_write_buffer_limits(high=8192, low=2048)

    async def flush(self):
        while True:
            try:
                self.writer.write(self.tls.bio_read(65536))
            except SSL.WantReadError:
                break
        await self.writer.drain()

    async def feed(self):
        await self.flush()
        data = await self.reader.read(16384)
        if not data:
            raise PathError("TCP EOF")
        self.tls.bio_write(data)

    async def handshake(self, name=None):
        if name is None:
            self.tls.set_accept_state()
        else:
            self.tls.set_connect_state()
            self.tls.set_tlsext_host_name(name.encode("ascii"))
        while True:
            try:
                self.tls.do_handshake()
                break
            except SSL.WantReadError:
                await self.feed()
            except SSL.Error as exc:
                await self.flush()
                raise AuthError("TLS handshake rejected") from exc
        await self.flush()
        if name is not None:
            try:
                verify_hostname(self.tls, name)
            except (CertificateError, VerificationError) as exc:
                raise AuthError("certificate hostname mismatch") from exc
        selected = self.tls.get_alpn_proto_negotiated().decode("ascii")
        if (SSL._lib.SSL_session_reused(self.tls._ssl) or self.tls.get_group_name() != "X25519MLKEM768"
                or selected not in CARRIERS["tcp"] or (name is not None and selected != self.alpn)
                or self.tls.get_cipher_name() != "TLS_AES_256_GCM_SHA384"):
            raise AuthError("TLS profile mismatch")
        self.binding = self.tls.export_keying_material(LABEL, 32, b"")
        if selected == "h2":
            self.http = H2Body(self, name is not None)
            await self.http.start(name)

    async def send(self, kind, data):
        await self.output.send(kind, data)

    async def write_frame(self, kind, data):
        frame = encode(kind, data)
        if self.http:
            await self.http.write(kind, frame)
        else:
            await self.write_plain(frame)

    async def write_plain(self, frame):
        if self.tls.send(frame) != len(frame):
            raise PathError("short TLS write")
        await self.flush()

    async def read_exact(self, size):
        result = bytearray()
        while len(result) < size:
            try:
                result.extend(self.tls.recv(size - len(result)))
            except SSL.WantReadError:
                await self.feed()
            except SSL.ZeroReturnError as exc:
                raise PathError("TLS close_notify") from exc
        return bytes(result)

    async def read_some(self):
        while True:
            try:
                return self.tls.recv(16384)
            except SSL.WantReadError:
                await self.feed()
            except SSL.ZeroReturnError as exc:
                raise PathError("TLS close_notify") from exc

    async def recv(self):
        if self.http:
            return await self.http.recv()
        kind, n = parse_header(await self.read_exact(HEADER.size))
        return kind, await self.read_exact(n)
