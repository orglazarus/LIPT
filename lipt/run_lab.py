# SPDX-License-Identifier: MPL-2.0
"""Run ordinary bidirectional packet exchange through a selected LIPT transport."""
import argparse
import asyncio
import json
import time

from wire import ALPN, CARRIERS
from lab import Lab
from packets import packet


async def demo(mode, seconds, alpn):
    async with Lab() as lab:
        lab.start(paths=((0, mode, alpn),))
        await lab.ready()
        count = total = 0
        start = time.monotonic()
        while count == 0 or time.monotonic() - start < seconds:
            version = 4 if count % 2 == 0 else 6
            a, b = await lab.exchange(packet(1100, version), packet(1100, version, client=False))
            count += 1
            total += a + b
        print(json.dumps(dict(transport=mode, alpn=alpn, authenticated=True, group="X25519MLKEM768",
                              verified_ip_bytes=total, round_trips=count,
                              elapsed_s=round(time.monotonic()-start, 4)), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("udp", "tcp"), default="udp")
    parser.add_argument("--seconds", type=float, default=1.0)
    parser.add_argument("--alpn", choices=(ALPN, "h2", "h3"), default=ALPN)
    args = parser.parse_args()
    if args.alpn not in CARRIERS[args.mode]:
        parser.error("ALPN incompatible with transport")
    asyncio.run(demo(args.mode, args.seconds, args.alpn))
