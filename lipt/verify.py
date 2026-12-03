# SPDX-License-Identifier: MPL-2.0
"""Reproduce the local experiments. Exit status is nonzero on any failed assertion."""
import argparse
import asyncio
import json
import time
import traceback
from functools import partial
from pathlib import Path
import platform
from datetime import datetime, timezone
from OpenSSL import SSL
from importlib.metadata import version

import checks as c
import edge_checks as e
import revision_checks as rev
from wire import ALPN, Kind
import security_checks as s


async def main(args):
    cases = {
        "ipv4-ipv6-quic": partial(c.bulk, "udp"),
        "ipv4-ipv6-tcp": partial(c.bulk, "tcp"),
        "http2": partial(c.bulk, "tcp", 0, "h2"),
        "http3": partial(c.bulk, "udp", 0, "h3"),
        "sustained": partial(c.bulk, "udp", args.duration),
        "sustained-h2": partial(c.bulk, "tcp", args.duration, "h2"),
        "sustained-h3": partial(c.bulk, "udp", args.duration, "h3"),
        "classical-only-h2": partial(s.classical_only, "tcp", "h2"),
        "classical-only-h3": partial(s.classical_only, "udp", "h3"),
        "silent-preauth-h2": partial(rev.silent_open, "tcp", "h2"),
        "silent-preauth-h3": partial(rev.silent_open, "udp", "h3"),
        "sustained-tcp": partial(c.bulk, "tcp", args.duration),
        **{name: partial(c.switch, name) for name in ("byte-cut","packet-cut","time-cut",
                "tcp-byte-cut","udp-denied","prefix","mtu","network-switch")},
        "name-resolution-and-restart": c.cached_dns,
        "allowlist": partial(c.blackout,True), "outage": partial(c.blackout,False),
        "udp-loss-and-delay": c.loss_delay, "packet-fds": c.packet_ports,
        **{"refresh-"+alpn.replace("/", "-")+"-"+mode: partial(rev.refresh_on_wire, mode, alpn)
           for mode, alpn in (("udp", ALPN), ("tcp", ALPN), ("udp", "h3"), ("tcp", "h2"))},
        "first-ping-loss": partial(rev.first_loss, Kind.PING),
        "first-pong-loss": partial(rev.first_loss, Kind.PONG),
        "late-socket": rev.late_socket, "clock-recovery": rev.clock_recovery,
        "priority": rev.priority, "padding": rev.padding, "one-way-loss": rev.one_way,
        "h3-to-h2": rev.http_failover,
        "mtu-boundary": e.mtu_boundary, "wire-vectors": e.transcript_vectors,
        "visible-clienthello": e.visible_hello, "device-process": e.device_process,
        "profile": s.bad_profile, "frames-and-source": s.bad_frames,
        "corrupted-mlkem": s.damaged_kem,
    }
    for mode in ("tcp","udp"):
        cases["silent-preauth-"+mode]=partial(rev.silent_open,mode)
        cases["classical-only-"+mode]=partial(s.classical_only,mode)
        cases["wrong-name-"+mode]=partial(s.negative_identity,mode,True)
        cases["device-auth-"+mode]=partial(s.negative_identity,mode,False)
        cases["untrusted-cert-"+mode]=partial(e.rejected_credentials,mode,True)
        cases["revoked-device-"+mode]=partial(e.rejected_credentials,mode,False)
        cases["replay-"+mode]=partial(s.replay,mode)
    unknown = set(args.case or []) - cases.keys()
    if unknown:
        raise SystemExit(f"unknown cases: {sorted(unknown)}")
    results=[]
    for name, run in cases.items():
        if args.case and name not in args.case:
            continue
        row={"case":name}
        start=time.monotonic()
        try:
            async with asyncio.timeout(max(15,args.duration+8)):
                row["observed"]=await run()
            row["status"]="pass"
        except Exception as exc:
            row.update(status="fail", error=f"{type(exc).__name__}: {exc}")
            traceback.print_exc()
        row["seconds"]=round(time.monotonic()-start,3)
        results.append(row)
        print(f"{row['status']:4} {name} ({row['seconds']}s)",flush=True)
    if not results:
        raise SystemExit("no cases selected")
    report=dict(completed_utc=datetime.now(timezone.utc).isoformat(),
                openssl=SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode(), platform=platform.platform(),python=platform.python_version(),
                packages={p:version(p) for p in ("aioquic","cryptography","pyOpenSSL","service-identity","h2")},
                duration_target=args.duration,results=results)
    if args.json:
        Path(args.json).write_text(json.dumps(report,indent=2)+"\n")
    return int(any(row["status"]!="pass" for row in results))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration",type=float,default=30)
    parser.add_argument("--case",action="append")
    parser.add_argument("--json")
    raise SystemExit(asyncio.run(main(parser.parse_args())))
