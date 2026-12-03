# SPDX-License-Identifier: MPL-2.0
"""A recovery-only connection can fetch a public signed profile, without opening a tunnel."""
import asyncio

from pq import build_proof
from session import NETWORK_ERRORS
from transport import dial
from wire import Kind, PathError, ProtocolError


async def fetch_profile(identity, endpoints):
    last = None
    for ep in endpoints:
        try:
            async with asyncio.timeout(2):
                async with dial(ep.mode, ep.address, ep.port, ep.name, identity, 1, ep.alpn) as link:
                    await link.send(Kind.REFRESH, build_proof(identity.token, b"R", link.binding))
                    kind, body = await link.recv()
                    if kind != Kind.PROFILE:
                        raise ProtocolError("unexpected profile response")
                    await link.send(Kind.ACK, b"")
                    return body
        except NETWORK_ERRORS as exc:
            last = exc
    raise PathError("profile endpoints exhausted") from last
