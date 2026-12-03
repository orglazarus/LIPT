# SPDX-License-Identifier: MPL-2.0
"""Join two inherited point-to-point packet interfaces through a real loopback LIPT session."""
import argparse
import asyncio
import json

from identity import Identity
from wire import ALPN, CARRIERS
from ports import TunFD
from session import Client, Endpoint, Gateway


async def run(args):
    if args.client_fd == args.gateway_fd:
        raise ValueError("packet interfaces must be distinct")
    identity = Identity()
    left = TunFD(args.client_fd, args.client_utun)
    right = TunFD(args.gateway_fd, args.gateway_utun)
    gateway = await Gateway(identity, right).start()
    try:
        ep = Endpoint("127.0.0.1", gateway.number, mode=args.mode, alpn=args.alpn)
        client = Client(identity, left, [ep])
        task = asyncio.create_task(client.run())
        try:
            async with asyncio.timeout(5):
                while client.active is None:
                    if task.done():
                        task.result()
                    await asyncio.sleep(0.01)
            print(json.dumps({"ready": True, "transport": args.mode, "alpn": args.alpn, "mtu": 1280}), flush=True)
            if args.seconds:
                done, _ = await asyncio.wait([task], timeout=args.seconds)
                if task in done:
                    task.result()
            else:
                await task
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    finally:
        await gateway.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-fd", type=int, required=True)
    parser.add_argument("--gateway-fd", type=int, required=True)
    parser.add_argument("--client-utun", action="store_true", help="Darwin AF prefix on client FD")
    parser.add_argument("--gateway-utun", action="store_true", help="Darwin AF prefix on gateway FD")
    parser.add_argument("--mode", choices=("udp", "tcp"), default="udp")
    parser.add_argument("--seconds", type=float, default=0, help="optional runtime after setup")
    parser.add_argument("--alpn", choices=(ALPN, "h2", "h3"), default=ALPN)
    args = parser.parse_args()
    if args.alpn not in CARRIERS[args.mode]:
        parser.error("ALPN incompatible with transport")
    if args.seconds < 0:
        parser.error("--seconds must be nonnegative")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        raise SystemExit(130)
