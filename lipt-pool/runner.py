# SPDX-License-Identifier: MPL-2.0
"""One Linux forwarding namespace per device slot; a single unprivileged Rust H2 listener."""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import time
from contextlib import ExitStack
from gateway import network_port, drop_setup_privileges, stop

def run(state):
    here=Path(__file__).resolve().parent
    with (Path(os.environ["CREDENTIALS_DIRECTORY"])/"startup").open("rb") as f:
        obj=json.loads(f.read(262145))
    cfg=obj["gateway"]
    tokens=obj["tokens"]
    if len(set(tokens))!=len(tokens) or not 1<=len(tokens)<=16:
        raise ValueError("invalid credential capacity")
    links=json.loads(subprocess.check_output(["ip","-j","address","show"]))
    host_ips=[a["local"] for link in links for a in link["addr_info"] if a["scope"]=="global"]
    with ExitStack() as stack:
        children=[];slots=[]
        for token in tokens:
            fd,workers=network_port(stack,here/"pkg",host_ips)
            slots.append(dict(token=token,packet_fd=fd));children.extend(workers)
        settings=json.loads((state/"settings.json").read_text())
        cfg.update(listen="0.0.0.0:"+str(settings["port"]),packet_fd=-1)
        payload=dict(gateway=cfg,slots=slots,access_file=str(state/"access.json"))
        user=pwd.getpwnam("nobody")
        core=subprocess.Popen([str(here/"lipt"),"multi-gateway"],stdin=subprocess.PIPE,
            pass_fds=[s["packet_fd"] for s in slots],user=user.pw_uid,group=user.pw_gid,extra_groups=[])
        stack.callback(stop,core);children.append(core)
        drop_setup_privileges()
        with core.stdin as pipe:pipe.write(json.dumps(payload).encode())
        while all(p.poll() is None for p in children):time.sleep(.25)
        raise RuntimeError("pool component exited")

if __name__=="__main__":run(Path(sys.argv[1]))
