// SPDX-License-Identifier: MPL-2.0
use crate::{
    config::{Config, Route},
    http,
    link::*,
    native, tls,
};
use anyhow::{Context, Result, bail, ensure};
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::TlsStream;

async fn tcp_link<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    stream: TlsStream<T>,
    binding: [u8; 32],
    alpn: &[u8],
    name: Option<&str>,
) -> Result<Link> {
    let (mut link, tx, w) = if alpn == b"h2" { Link::h2(binding) } else { Link::new(binding) };
    match alpn {
        b"h2" => http::h2(stream, name, &mut link, tx, w).await?,
        b"lipt/2" => {
            let (r, s) = tokio::io::split(stream);
            link.task(&tx, frames(r, tx.clone(), |_| true));
            link.task(&tx, stream_writer(s, w));
        }
        _ => bail!("unknown TCP ALPN"),
    };
    Ok(link)
}
pub async fn tcp_server(stream: TcpStream, c: Arc<rustls::ServerConfig>) -> Result<Link> {
    stream.set_nodelay(true)?;
    let s = tokio_rustls::TlsAcceptor::from(c).accept(stream).await?;
    let session = s.get_ref().1;
    let b = session.export_keying_material([0; 32], tls::LABEL, Some(&[]))?;
    let a = session.alpn_protocol().context("missing ALPN")?.to_vec();
    tcp_link(s.into(), b, &a, None).await
}
pub fn quic_server(c: &Config, addr: SocketAddr) -> Result<quinn::Endpoint> {
    let q = QuicServerConfig::with_initial(tls::server(c, true)?, tls::initial()?)?;
    let mut s = quinn::ServerConfig::with_crypto(Arc::new(q));
    s.transport_config(tls::transport());
    Ok(quinn::Endpoint::server(s, addr)?)
}
pub async fn quic_link(conn: quinn::Connection, name: Option<&str>) -> Result<Link> {
    let mut b = [0; 32];
    conn.export_keying_material(&mut b, tls::LABEL, &[])
        .map_err(|_| anyhow::anyhow!("QUIC exporter unavailable"))?;
    let hs = conn
        .handshake_data()
        .context("QUIC handshake")?
        .downcast::<HandshakeData>()
        .map_err(|_| anyhow::anyhow!("TLS metadata"))?;
    let (mut link, tx, w) = Link::new(b);
    link.connection = Some(conn.clone());
    match hs.protocol.as_deref() {
        Some(b"lipt/2") => native::attach(conn, name.is_some(), &mut link, tx, w).await?,
        Some(b"h3") => http::h3(conn, name, &mut link, tx, w).await?,
        _ => bail!("unknown QUIC ALPN"),
    };
    Ok(link)
}
#[derive(Debug)]
pub struct IdentityRejected;
impl std::fmt::Display for IdentityRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TLS peer identity rejected")
    }
}
impl std::error::Error for IdentityRejected {}
#[cfg(target_os = "macos")]
async fn personal_tcp(addr: SocketAddr) -> Result<TcpStream> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" { fn lipt_scope_ipv4(fd: libc::c_int) -> libc::c_int; }
    let std::net::IpAddr::V4(ip) = addr.ip() else { bail!("personal gateway requires IPv4") };
    ensure!(crate::wire::public_v4(ip.octets()), "public gateway address required");
    let sock = tokio::net::TcpSocket::new_v4()?;
    let err = unsafe { lipt_scope_ipv4(sock.as_raw_fd()) };
    if err != 0 { return Err(std::io::Error::from_raw_os_error(err)).context("bind outer tunnel to uplink"); }
    if let Some(value)=std::env::var_os("LIPT_GUARD_PORT_BASE"){
        let base:u16=value.to_str().context("guard port encoding")?.parse()?;
        ensure!((49152..=65528).contains(&base),"guard port range");
        let mut bound=false;
        for offset in 0..8 {
            match sock.bind(SocketAddr::from(([0,0,0,0],base+offset))) {
                Ok(())=>{bound=true;break;}
                Err(e) if e.kind()==std::io::ErrorKind::AddrInUse=>continue,
                Err(e)=>return Err(e.into())
            }
        }
        ensure!(bound,"guard transport ports in use");
    }
    Ok(sock.connect(addr).await?)
}

pub(crate) fn limit_h2_socket(tcp: &TcpStream) -> Result<()> {
    use std::os::fd::AsRawFd;
    fn set(fd: libc::c_int, level: libc::c_int, opt: libc::c_int, value: libc::c_int) -> Result<()> {
        // setsockopt copies this integer during the call. The stream owns fd.
        let rc = unsafe { libc::setsockopt(fd, level, opt, (&value as *const libc::c_int).cast(),
                                           std::mem::size_of_val(&value) as libc::socklen_t) };
        if rc < 0 { return Err(std::io::Error::last_os_error().into()); }
        Ok(())
    }
    set(tcp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, 48 * 1024)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    set(tcp.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, 16 * 1024)?;
    Ok(())
}

pub(crate) async fn outer_tcp(_c:&Config, addr:SocketAddr) -> Result<TcpStream> {
    #[cfg(target_os="macos")]
    let tcp=if _c.utun && _c.internet {personal_tcp(addr).await?} else {TcpStream::connect(addr).await?};
    #[cfg(target_os="android")]
    let tcp={
        let sock=if addr.is_ipv4(){tokio::net::TcpSocket::new_v4()?}else{tokio::net::TcpSocket::new_v6()?};
        use std::os::fd::AsRawFd;
        ensure!(unsafe{crate::android::lipt_android_protect(sock.as_raw_fd())}==1,"uplink protection failed");
        sock.connect(addr).await?
    };
    #[cfg(not(any(target_os="macos",target_os="android")))]
    let tcp=TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

pub(crate) async fn connect_tls<T:tokio::io::AsyncRead+tokio::io::AsyncWrite+Unpin>(
    io:T, name:&str, conf:Arc<rustls::ClientConfig>, alpn:&[u8]
) -> Result<tokio_rustls::client::TlsStream<T>> {
    let tls=tokio_rustls::TlsConnector::from(conf).connect(name.to_owned().try_into()?,io).await.map_err(|e|{
        if matches!(e.get_ref().and_then(|err|err.downcast_ref::<rustls::Error>()),Some(rustls::Error::InvalidCertificate(_))) {
            anyhow::Error::new(IdentityRejected)
        } else {e.into()}
    })?;
    ensure!(tls.get_ref().1.alpn_protocol()==Some(alpn),"ALPN mismatch");
    Ok(tls)
}
pub(crate) async fn client_link<T:tokio::io::AsyncRead+tokio::io::AsyncWrite+Unpin+Send+'static>(c:&Config,r:&Route,io:T)->Result<Link> {
    let s=connect_tls(io,&r.name,tls::client(c,&r.alpn)?,r.alpn.as_bytes()).await?;
    let b=s.get_ref().1.export_keying_material([0;32],tls::LABEL,Some(&[]))?;
    tcp_link(s.into(),b,r.alpn.as_bytes(),Some(&r.name)).await
}
pub async fn dial(c: &Config, r: &Route) -> Result<Link> {
    if r.mode=="tcp" {
        let tcp = outer_tcp(c,r.addr()).await?;
        if r.alpn == "h2" { limit_h2_socket(&tcp)?; }
        return client_link(c,r,tcp).await;
    }
    let conf=tls::client(c,&r.alpn)?;
    let mut ep = quinn::Endpoint::client(
        if r.ip.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()?,
    )?;
    let mut cc = quinn::ClientConfig::new(Arc::new(QuicClientConfig::with_initial(
        conf,
        tls::initial()?,
    )?));
    cc.transport_config(tls::transport());
    ep.set_default_client_config(cc);
    let conn = ep.connect(r.addr(), &r.name)?.await.map_err(|e| {
        if let quinn::ConnectionError::TransportError(t) = &e {
            if matches!(
                u64::from(t.code),
                298 | 299 | 300 | 301 | 302 | 304 | 305 | 372
            ) {
                return anyhow::Error::new(IdentityRejected);
            }
        }
        anyhow::Error::new(e)
    })?;
    let mut link = quic_link(conn, Some(&r.name)).await?;
    link.endpoint = Some(ep);
    Ok(link)
}
