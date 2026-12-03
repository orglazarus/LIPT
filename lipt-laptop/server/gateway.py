# SPDX-License-Identifier: MPL-2.0
"""One authenticated Internet gateway. All forwarding and NAT rules are private to its netns."""
import array
import base64
import ctypes
import fcntl
import json
import ipaddress
import os
from pathlib import Path
import pwd
import resource
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import ExitStack

HERE=Path(__file__).resolve().parent
def run(*args, data=None):
    subprocess.run(args,input=data,check=True,stdout=subprocess.DEVNULL)

def drop_setup_privileges():
    nobody = pwd.getpwnam("nobody")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    os.setgroups([])
    os.setgid(nobody.pw_gid)
    os.setuid(nobody.pw_uid)
    if libc.prctl(4, 0, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE")

def netchild(fd, host_ips):
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.unshare(0x40000000): raise OSError(ctypes.get_errno(),"unshare network namespace")
    assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
    with socket.socket(fileno=fd) as ctl, open("/dev/net/tun","r+b",buffering=0) as tun, open("/dev/net/tun","r+b",buffering=0) as tap:
        fcntl.ioctl(tun,0x400454ca,struct.pack("16sH22x",b"lipt0",0x1001))
        run("ip","link","set","lo","up")
        run("ip","link","set","lipt0","addrgenmode","none","mtu","1280","up")
        run("ip","addr","add","192.0.2.2","peer","192.0.2.1/32","dev","lipt0")
        run("ip","-6","addr","add","fd3a::2/128","dev","lipt0","nodad")
        run("ip","-6","route","add","fd3a::1/128","dev","lipt0")
        fcntl.ioctl(tap,0x400454ca,struct.pack("16sH22x",b"tap0",0x1002))
        run("ip","link","set","tap0","mtu","1280","up")
        run("ip","addr","add","10.0.2.100/24","dev","tap0")
        run("ip","route","add","default","via","10.0.2.2","dev","tap0")
        ctl.sendmsg([b"T"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[tun.fileno(),tap.fileno()]))])
        if ctl.recv(1)!=b"G": raise RuntimeError("uplink setup interrupted")
        # libslirp's IPv6 network is fd00::/64. Static settings avoid dependence on RA during forwarding.
        run("ip","-6","addr","replace","fd00::100/64","dev","tap0","nodad")
        run("ip","-6","route","replace","default","via","fd00::2","dev","tap0")
        block_host="".join(f'  iifname "lipt0" oifname "tap0" {"ip" if addr.version==4 else "ip6"} daddr {addr} drop\n' for addr in host_ips)
        run("nft","-f","-",data="""
table inet laptop {
 chain forward { type filter hook forward priority filter; policy drop;
  iifname "tap0" oifname "lipt0" ct state established,related accept
HOST_IPS  iifname "lipt0" oifname "tap0" ip daddr { 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } drop
  iifname "lipt0" oifname "tap0" ip6 daddr { fc00::/7, fe80::/10, fec0::/10 } drop
  iifname "lipt0" oifname "tap0" ip saddr 192.0.2.1 accept
  iifname "lipt0" oifname "tap0" ip6 saddr fd3a::1 accept
 }
 chain nat { type nat hook postrouting priority srcnat; policy accept;
  oifname "tap0" ip saddr 192.0.2.1 masquerade
  oifname "tap0" ip6 saddr fd3a::1 masquerade
 }
}
""".replace("HOST_IPS",block_host).encode())
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
        Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1\n")
        drop_setup_privileges()
        ctl.send(b"R")
        ctl.recv(1)

def stop(p):
    if p.poll() is None: p.terminate()
    try: p.wait(timeout=3)
    except subprocess.TimeoutExpired: p.kill();p.wait()

def listener(slot):
    addr=Path("/run")/f"lipt-laptop-{slot}.sock"
    if addr.exists(): addr.unlink()
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            os.umask(0o077);s.bind(str(addr));s.listen(1);s.settimeout(30)
            with s.accept()[0] as c:
                _,uid,_=struct.unpack("3i",c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                if uid!=0: raise PermissionError("provisioner must be root")
                cfg=json.loads(c.makefile("rb").readline(262145))
    finally:
        addr.unlink(missing_ok=True)
    return cfg

def network_port(stack,pkg,host_ips):
    ctl,other=socket.socketpair()
    stack.enter_context(ctl);stack.enter_context(other)
    ns=subprocess.Popen([sys.executable,"-B",__file__,"namespace",str(other.fileno()),*host_ips],pass_fds=(other.fileno(),))
    stack.callback(stop,ns);other.close()
    ctl.settimeout(10)
    msg,anc,*_=ctl.recvmsg(1,socket.CMSG_SPACE(8))
    if msg!=b"T" or not anc: raise RuntimeError("no TUN descriptor")
    fd,tap=struct.unpack("ii",anc[0][2][:8]);stack.callback(os.close,fd);stack.callback(os.close,tap)
    nobody=pwd.getpwnam("nobody")
    rd,wr=os.pipe()
    try:
        uplink=subprocess.Popen([str(pkg/"usr/bin/slirp4netns"),"--netns-type=tapfd","--enable-ipv6","--mtu=1280",
            "--disable-host-loopback","--disable-dns","--enable-seccomp",
            f"--ready-fd={wr}",str(tap)],pass_fds=(wr,tap),user=nobody.pw_uid,group=nobody.pw_gid,extra_groups=[],
            env=dict(os.environ,LD_LIBRARY_PATH=str(pkg/"usr/lib/x86_64-linux-gnu")))
    finally: os.close(wr)
    stack.callback(stop,uplink)
    try:
        if not select.select([rd],[],[],10)[0] or not os.read(rd,1): raise RuntimeError("slirp startup failed")
    finally: os.close(rd)
    ctl.send(b"G")
    if ctl.recv(1)!=b"R": raise RuntimeError("gateway routing failed")
    return fd, [ns,uplink]

def gateway(cfg,port,pkg):
    if not 1<=port<=65535: raise ValueError("invalid TCP port")
    links=json.loads(subprocess.check_output(["ip","-j","address","show"]))
    host_ips=[str(ipaddress.ip_address(a["local"])) for link in links for a in link["addr_info"] if a["scope"]=="global"]
    assert cfg["public_h2"] and cfg["internet"] and cfg["role"]=="gateway"
    with ExitStack() as stack:
        fd,children=network_port(stack,pkg,host_ips)
        nobody=pwd.getpwnam("nobody")
        core=subprocess.Popen([str(HERE/"lipt")],stdin=subprocess.PIPE,pass_fds=(fd,),user=nobody.pw_uid,
                         group=nobody.pw_gid,extra_groups=[])
        stack.callback(stop,core)
        drop_setup_privileges()
        core.stdin.write(json.dumps(dict(cfg,listen=f"0.0.0.0:{port}",packet_fd=fd)).encode());core.stdin.close()
        while all(p.poll() is None for p in [core,*children]): time.sleep(.5)
        raise RuntimeError("gateway component exited")

if __name__=="__main__":
    if sys.argv[1]=="namespace":
        netchild(int(sys.argv[2]),[ipaddress.ip_address(a) for a in sys.argv[3:]])
    elif sys.argv[1]=="ephemeral":
        raw=sys.stdin.buffer.read(262145)
        if len(raw)>262144: raise ValueError("oversized gateway descriptor")
        gateway(json.loads(raw),int(sys.argv[3]),Path(sys.argv[2]))
    else:
        slot=sys.argv[1]
        gateway(listener(slot),{"a":24443,"b":24444}[slot],Path(sys.argv[2]))
