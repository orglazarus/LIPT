# SPDX-License-Identifier: MPL-2.0
"""QUIC v1 DATAGRAM + stream 0, or TLS 1.3 over TCP. Shared wire messages."""
import asyncio
from contextlib import asynccontextmanager
from functools import partial

from aioquic.asyncio import connect, serve, QuicConnectionProtocol
from aioquic.quic import events
from aioquic.quic.packet import QuicProtocolVersion

from wire import ALPN, CARRIERS, DATA, DATAGRAM_IP, Kind, HEADER, AuthError, PathError, ProtocolError, encode, parse_header


from http_carriers import H3Body
from tcp_tls import TLSLink
from pq import configure_quic


class QUICLink(QuicConnectionProtocol):
    def __init__(self, *args, accepted=None, **kwargs):
        super().__init__(*args, **kwargs)
        configure_quic(self)
        self.binding = self.http = None
        self.accepted = accepted
        self.frames = asyncio.Queue(128)
        self.pending = {0: bytearray(), 2: bytearray(), 3: bytearray()}
        self.authenticated = False
        self.finished_tls = False
        self.failed = None
        self.negotiated = asyncio.Event()

    def fail(self, cause):
        if self.failed is not None:
            return
        self.failed = cause
        self.negotiated.set()
        while not self.frames.empty():
            self.frames.get_nowait()
        self.frames.put_nowait(None)

    def quic_event_received(self, e):
        try:
            if isinstance(e, events.ProtocolNegotiated) and e.alpn_protocol == "h3":
                self.http = H3Body(self._quic)
            elif isinstance(e, events.HandshakeCompleted):
                if (e.alpn_protocol not in self._quic.configuration.alpn_protocols or e.early_data_accepted or e.session_resumed
                        or self.binding is None):
                    raise ProtocolError("QUIC ALPN or early data")
                self.finished_tls = True
                if self.http and self._quic.configuration.is_client:
                    self.http.start(self._quic.configuration.server_name)
                    self.transmit()
                self.negotiated.set()
                if self.accepted:
                    self.accepted(self)
            elif isinstance(e, events.ConnectionTerminated):
                if e.error_code in {256 + n for n in (42, 43, 44, 45, 46, 48, 49, 116)}:
                    self.fail(AuthError(e.reason_phrase or "TLS identity rejected"))
                else:
                    self.fail(PathError(f"QUIC closed ({e.error_code})"))
            elif self.http and isinstance(e, events.StreamDataReceived):
                if not self.finished_tls:
                    raise ProtocolError("HTTP data before handshake")
                self.http.receive(e, self.frames.put_nowait)
                self.transmit()
            elif isinstance(e, (events.StreamReset, events.StopSendingReceived)):
                raise ProtocolError("control stream reset")
            elif isinstance(e, events.StreamDataReceived):
                peer_stream = 3 if self._quic.configuration.is_client else 2
                if e.stream_id not in (0, peer_stream) or not self.finished_tls:
                    raise ProtocolError("unexpected stream")
                pending = self.pending[e.stream_id]
                pending.extend(e.data)
                while len(pending) >= HEADER.size:
                    kind, size = parse_header(pending[:HEADER.size])
                    if e.stream_id == 0 and kind in DATA:
                        raise ProtocolError("data on control stream")
                    if e.stream_id != 0 and (kind != Kind.IP or size <= DATAGRAM_IP):
                        raise ProtocolError("invalid packet stream")
                    end = HEADER.size + size
                    if len(pending) < end:
                        break
                    self.frames.put_nowait((kind, bytes(pending[HEADER.size:end])))
                    del pending[:end]
                if e.end_stream:
                    raise ProtocolError("control stream ended")
            elif isinstance(e, events.DatagramFrameReceived):
                if not self.finished_tls or len(e.data) < HEADER.size:
                    raise ProtocolError("early or short datagram")
                kind, size = parse_header(e.data[:HEADER.size])
                if kind not in DATA or size > DATAGRAM_IP or len(e.data) != HEADER.size + size:
                    raise ProtocolError("invalid datagram")
                self.frames.put_nowait((kind, e.data[HEADER.size:]))
        except PathError as exc:
            self.fail(exc)
            self.close()
        except (ProtocolError, asyncio.QueueFull) as exc:
            self.fail(ProtocolError(str(exc) or "receive queue full"))
            self.close(error_code=1 if self.authenticated else 0)

    async def send(self, kind, data):
        if self.failed:
            raise self.failed
        frame = encode(kind, data)
        if self.http:
            stream = self._quic._streams.get(0)
            while stream and len(stream.sender._buffer) >= 32768:
                if self.failed:
                    raise self.failed
                await asyncio.sleep(0.005)
            self.http.write(kind, frame)
        elif kind == Kind.IP and len(data) > DATAGRAM_IP:
            stream_id = 2 if self._quic.configuration.is_client else 3
            stream = self._quic._streams.get(stream_id)
            while stream and len(stream.sender._buffer) >= 32768:
                if self.failed:
                    raise self.failed
                await asyncio.sleep(0.005)
            self._quic.send_stream_data(stream_id, frame)
        elif kind in DATA:
            if len(data) > DATAGRAM_IP:
                raise ProtocolError("oversized unreliable frame")
            if len(self._quic._datagrams_pending) >= 128:
                raise PathError("QUIC transmit queue full")
            self._quic.send_datagram_frame(frame)
        else:
            self._quic.send_stream_data(0, frame)
        self.transmit()
        await asyncio.sleep(0)

    async def recv(self):
        if self.failed:
            raise self.failed
        item = await self.frames.get()
        if item is None:
            raise self.failed
        return item


@asynccontextmanager
async def dial(mode, host, port, name, identity, timeout, alpn=ALPN):
    if alpn not in CARRIERS.get(mode, ()):
        raise ProtocolError("unsupported carrier ALPN")
    if mode == "udp":
        config = identity.quic(False, name, alpn)
        config.supported_versions = [QuicProtocolVersion.VERSION_1]
        async with connect(host, port, configuration=config, create_protocol=QUICLink,
                           wait_connected=False) as link:
            link.transmit()
            await asyncio.wait_for(link.negotiated.wait(), timeout)
            if link.failed:
                raise link.failed
            yield link
        return
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout)
    link = TLSLink(reader, writer, identity.tcp(False, alpn), alpn)
    try:
        await asyncio.wait_for(link.handshake(name), timeout)
        yield link
    finally:
        writer.close()
        await link.output.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout)
        except (OSError, TimeoutError):
            writer.transport.abort()


async def listeners(identity, spawn, handle):
    async def tcp(reader, writer):
        link = TLSLink(reader, writer, identity.tcp(True))
        try:
            await asyncio.wait_for(link.handshake(), 2)
            await handle(link)
        finally:
            writer.close()
            await link.output.close()
    def accept_tcp(reader, writer):
        if not spawn(tcp(reader, writer)):
            writer.close()
    server = await asyncio.start_server(accept_tcp, "127.0.0.1", 0,
                                       backlog=32)
    port = server.sockets[0].getsockname()[1]
    def accepted(link):
        async def run():
            try:
                await handle(link)
            finally:
                link.close()
        if not spawn(run()):
            link.close()
    try:
        config = identity.quic(True)
        config.supported_versions = [QuicProtocolVersion.VERSION_1]
        udp = await serve("127.0.0.1", port, configuration=config,
                          create_protocol=partial(QUICLink, accepted=accepted))
    except BaseException:
        server.close()
        await server.wait_closed()
        raise
    return server, udp, port
