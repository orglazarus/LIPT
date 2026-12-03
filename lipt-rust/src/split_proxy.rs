// SPDX-License-Identifier: MPL-2.0
// The helper passes an already bound loopback listener and a dedicated socket factory.
// A policy read or interface binding failure never falls back to an unscoped connect.
use crate::policy::{Action, Policy};
use anyhow::{Context,Result,bail,ensure};
use std::{ffi::{CStr,CString},net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr},os::fd::{AsRawFd,FromRawFd},sync::Arc,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpSocket,TcpStream},time::timeout};
unsafe extern "C" {
    fn lipt_split_offlink(family:i32,dest:*const u8)->i32;
    fn lipt_split_socket(family:i32)->i32;
    fn lipt_split_owner(client:u16,listener:u16,id:*mut libc::c_char,cap:usize)->i32;
}
fn public(ip:IpAddr)->bool {
    match ip {
        IpAddr::V4(a) => {
            let [x,y,z,_]=a.octets();
            !(x==0 || x==10 || x==127 || x>=224 || (x==100 && (64..128).contains(&y))
                || (x==169 && y==254) || (x==172 && (16..32).contains(&y))
                || (x==192 && (y==168 || y==0 || (y==88 && z==99)))
                || (x==198 && (y==18 || y==19 || (y==51 && z==100))) || (x==203 && y==0 && z==113))
        }
        IpAddr::V6(a) => a.segments()[0]>>13==1 && a.segments()[0]!=0x2002 &&
            !(a.segments()[0]==0x2001 && (a.segments()[1]<0x200 || a.segments()[1]==0xdb8)),
    }
}
fn offlink(ip:IpAddr)->bool {
    unsafe {match ip {
        IpAddr::V4(a)=>lipt_split_offlink(libc::AF_INET,a.octets().as_ptr())==1,
        IpAddr::V6(a)=>lipt_split_offlink(libc::AF_INET6,a.octets().as_ptr())==1
    }}
}
#[derive(Debug)]
struct Reply(u8, &'static str);
impl std::fmt::Display for Reply {
    fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(self.1)}
}
impl std::error::Error for Reply {}
async fn outbound(sock:&mut TcpStream,p:&Policy,iface:u32,app:Option<&str>)->Result<TcpStream>{
    let mut head=[0;4];sock.read_exact(&mut head).await?;
    ensure!(head[0]==5 && head[2]==0,"invalid request");
    if head[1]!=1 {return Err(Reply(7,"unsupported command").into())}
    let (host,ips)=match head[3] {
        1 => { let mut b=[0;4];sock.read_exact(&mut b).await?;(None,vec![Ipv4Addr::from(b).into()]) }
        4 => { let mut b=[0;16];sock.read_exact(&mut b).await?;(None,vec![Ipv6Addr::from(b).into()]) }
        3 => {
            let n=sock.read_u8().await? as usize;let mut b=vec![0;n];sock.read_exact(&mut b).await?;
            let h=std::str::from_utf8(&b)?.trim_end_matches('.').to_ascii_lowercase();
            ensure!(crate::policy::valid_domain(&h) && h.contains('.') && h.parse::<IpAddr>().is_err(),"invalid destination name");
            let ips=crate::split_dns::lookup(&h).await.context(Reply(4,"DNS lookup failed"))?;(Some(h),ips)
        }
        _=>return Err(Reply(8,"unsupported address type").into())
    };
    let port=sock.read_u16().await?;
    if port==0 || matches!(port,53|853) || !ips.iter().all(|ip|public(*ip) && offlink(*ip)) {return Err(Reply(2,"restricted destination").into())}
    // All candidate addresses must agree before the name is permitted to leave directly.
    let action=ips.iter().map(|ip|p.decide(app,host.as_deref(),*ip)).max().context("empty addresses")?;
    if action==Action::Block {return Err(Reply(2,"blocked by policy").into())}
    let mut errors=Vec::new();
    for ip in ips {
        let v4=ip.is_ipv4();
        let s=if action==Action::Direct {
            let fd=unsafe{lipt_split_socket(if v4{libc::AF_INET}else{libc::AF_INET6})};
            if fd<0 {return Err(std::io::Error::last_os_error()).context("direct socket factory")} unsafe{TcpSocket::from_raw_fd(fd)}
        }else{
            let s=if v4{TcpSocket::new_v4()?}else{TcpSocket::new_v6()?};
            let (level,opt)=if v4{(libc::IPPROTO_IP,libc::IP_BOUND_IF)}else{(libc::IPPROTO_IPV6,libc::IPV6_BOUND_IF)};
            ensure!(unsafe{libc::setsockopt(s.as_raw_fd(),level,opt,(&iface as *const u32).cast(),4)}==0,"cannot bind VPN socket");
            s
        };
        match timeout(Duration::from_secs(3),s.connect(SocketAddr::new(ip,port))).await {
            Ok(Ok(remote))=>return Ok(remote),
            Ok(Err(err))=>errors.push((v4,err.raw_os_error())),
            Err(_)=>errors.push((v4,Some(libc::ETIMEDOUT)))
        }
    }
    let code=if errors.iter().all(|(_,e)|*e==Some(libc::ECONNREFUSED)){5}else{4};
    Err(anyhow::anyhow!("connect failed ({action:?}, v4/errno {errors:?})").context(Reply(code,"destination unreachable")))
}
async fn serve(mut client:TcpStream,p:Arc<Policy>,iface:u32,listener:u16)->Result<()> {
    let source=client.peer_addr()?;
    ensure!(source.ip()==Ipv4Addr::LOCALHOST,"nonlocal client");
    let (mut upstream,mut client)=timeout(Duration::from_secs(20),async move {
        let mut h=[0;2];client.read_exact(&mut h).await?;
        ensure!(h[0]==5 && h[1]>0,"SOCKS version");
        let mut methods=vec![0;h[1] as usize];client.read_exact(&mut methods).await?;
        static INSPECTIONS:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(4);
        let permit=INSPECTIONS.acquire().await?;
        let (owner,id)=tokio::task::spawn_blocking(move||{
            let _permit=permit;
            let mut id=[0i8;640];
            let owner=unsafe{lipt_split_owner(source.port(),listener,id.as_mut_ptr(),id.len())};
            (owner,unsafe{CStr::from_ptr(id.as_ptr())}.to_string_lossy().into_owned())
        }).await?;
        if owner==0 || !methods.contains(&0){client.write_all(&[5,255]).await?;bail!("unknown local socket owner")}
        client.write_all(&[5,0]).await?;
        let remote=outbound(&mut client,&p,iface,(owner==2).then_some(id.as_str())).await;
        let reply=[5,remote.as_ref().err().map_or(0,|e|e.downcast_ref::<Reply>().map_or(1,|r|r.0)),0,1,0,0,0,0,0,0];
        client.write_all(&reply).await?;
        Ok::<_,anyhow::Error>((remote?,client))
    }).await??;
    tokio::io::copy_bidirectional(&mut client,&mut upstream).await?;
    Ok(())
}
pub async fn run(nic:&str, hash:&str)->Result<()> {
    ensure!(unsafe{libc::geteuid()}!=0,"proxy must run unprivileged");
    let (p,actual)=crate::policy::snapshot()?;
    ensure!(p.flow_enabled() && actual==hash,"split policy changed");
    let iface=unsafe{libc::if_nametoindex(CString::new(nic)?.as_ptr())};
    ensure!(nic.starts_with("utun") && iface!=0,"split requires VPN interface");
    let limit=libc::timeval{tv_sec:1,tv_usec:0};
    for opt in [libc::SO_SNDTIMEO,libc::SO_RCVTIMEO]{
        ensure!(unsafe{libc::setsockopt(3,libc::SOL_SOCKET,opt,(&limit as *const libc::timeval).cast(),std::mem::size_of_val(&limit) as _)}==0,"factory timeout");
    }
    let listener=unsafe{std::net::TcpListener::from_raw_fd(4)};
    let addr=listener.local_addr()?;
    ensure!(addr.ip()==Ipv4Addr::LOCALHOST,"not loopback");
    listener.set_nonblocking(true)?;
    let listener=TcpListener::from_std(listener)?;
    let mut workers=tokio::task::JoinSet::new();
    let policy=Arc::new(p);
    ensure!(unsafe{libc::write(5,b"Y".as_ptr().cast(),1)}==1,"split ready channel");
    let parent=unsafe{libc::getppid()};ensure!(parent>1,"helper exited");
    let mut watch=tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            _=watch.tick()=>{ensure!(unsafe{libc::getppid()}==parent,"helper exited");}
            result=listener.accept(),if workers.len()<48 => {
                let (client,_)=result?;workers.spawn(serve(client,policy.clone(),iface,addr.port()));
            }
            done=workers.join_next(),if !workers.is_empty()=>{if let Some(Err(e))=done {return Err(e.into())}}
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn restricted_destinations(){
        for dest in ["127.0.0.1","169.254.169.254","10.0.1.1","0.0.0.0","255.255.255.255","::1","fc00::1","fe80::1","::ffff:127.0.0.1","64:ff9b::a00:1","2002:7f00:1::","2001:db8::1"]{
            assert!(!public(dest.parse().unwrap()),"{dest}")
        }
        for dest in ["1.1.1.1","2606:4700:4700::1111"]{assert!(public(dest.parse().unwrap()))}
    }
}
