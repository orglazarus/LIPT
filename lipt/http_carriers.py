# SPDX-License-Identifier: MPL-2.0
"""HTTP/2 and HTTP/3 duplex POST bodies. One bounded request stream per connection."""
import asyncio
from collections import deque

from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived as H3Data, HeadersReceived as H3Headers
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2 import events

from wire import HEADER, Kind, PathError, ProtocolError, parse_header


def request(name):
    return [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", name.encode("ascii")),
            (b":path", b"/"), (b"content-type", b"application/octet-stream")]


RESPONSE = [(b":status", b"200"), (b"content-type", b"application/octet-stream")]


class Body:
    def __init__(self, client):
        self.client = client
        self.headers_ok = False
        self.pending = bytearray()

    def headers(self, pairs):
        h = dict(pairs)
        if self.client:
            if h.get(b":status") != b"200":
                raise PathError("HTTP request declined")
        elif (h.get(b":method"), h.get(b":path"), h.get(b":scheme")) != (b"POST", b"/", b"https"):
            return False
        self.headers_ok = h.get(b"content-type") == b"application/octet-stream"
        return self.headers_ok

    def frames(self, data):
        if not self.headers_ok:
            raise ProtocolError("unexpected HTTP body")
        self.pending.extend(data)
        while len(self.pending) >= HEADER.size:
            kind, size = parse_header(self.pending[:HEADER.size])
            end = size + HEADER.size
            if len(self.pending) < end:
                break
            yield kind, bytes(self.pending[HEADER.size:end])
            del self.pending[:end]


class H3Body(Body):
    def __init__(self, quic):
        super().__init__(quic.configuration.is_client)
        self.http = H3Connection(quic)
        self.quic = quic

    def start(self, name):
        self.http.send_headers(0, request(name))

    def receive(self, event, put):
        for e in self.http.handle_event(event):
            if not isinstance(e, (H3Data, H3Headers)):
                continue
            if e.stream_id != 0:
                raise ProtocolError("unexpected HTTP request stream")
            if isinstance(e, H3Headers):
                if not self.headers(e.headers):
                    if not self.client:
                        self.http.send_headers(0, [(b":status", b"404")], end_stream=True)
                    continue
            else:
                for frame in self.frames(e.data):
                    put(frame)
            if e.stream_ended and self.headers_ok:
                raise PathError("HTTP/3 body ended")

    def write(self, kind, frame):
        if not self.client and kind in (Kind.ACCEPT, Kind.PROFILE):
            self.http.send_headers(0, RESPONSE)
        self.http.send_data(0, frame, end_stream=False)


class H2Body(Body):
    def __init__(self, link, client):
        super().__init__(client)
        self.link = link
        self.http = H2Connection(config=H2Configuration(client_side=client))
        self.inbox = deque()
        self.window = asyncio.Event()

    async def flush(self):
        data = self.http.data_to_send()
        if data:
            await self.link.write_plain(data)

    async def start(self, name):
        self.http.initiate_connection()
        if self.client:
            self.http.send_headers(1, request(name))
        await self.flush()

    async def write(self, kind, frame):
        if not self.client and kind in (Kind.ACCEPT, Kind.PROFILE):
            self.http.send_headers(1, RESPONSE)
        offset = 0
        while offset < len(frame):
            credit = self.http.local_flow_control_window(1)
            if credit <= 0:
                self.window.clear()
                await self.window.wait()
                continue
            size = min(credit, self.http.max_outbound_frame_size, len(frame)-offset)
            self.http.send_data(1, frame[offset:offset+size])
            offset += size
            await self.flush()

    async def recv(self):
        while not self.inbox:
            for e in self.http.receive_data(await self.link.read_some()):
                if isinstance(e, (events.RequestReceived, events.ResponseReceived)):
                    if e.stream_id != 1:
                        raise ProtocolError("unexpected HTTP/2 stream")
                    if not self.headers(e.headers) and not self.client:
                        self.http.send_headers(1, [(b":status", b"404")], end_stream=True)
                elif isinstance(e, events.DataReceived):
                    if e.stream_id != 1:
                        raise ProtocolError("data on unexpected HTTP/2 stream")
                    self.inbox.extend(self.frames(e.data))
                    if len(self.inbox) > 128:
                        raise ProtocolError("HTTP/2 receive queue full")
                    self.http.acknowledge_received_data(e.flow_controlled_length, 1)
                elif isinstance(e, events.WindowUpdated):
                    self.window.set()
                elif isinstance(e, (events.ConnectionTerminated, events.StreamReset)):
                    raise PathError("HTTP/2 connection or stream closed")
                elif isinstance(e, events.StreamEnded) and self.headers_ok:
                    raise PathError("HTTP/2 body ended")
            await self.flush()
        return self.inbox.popleft()
