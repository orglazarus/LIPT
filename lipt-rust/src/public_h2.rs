// SPDX-License-Identifier: MPL-2.0
use crate::site_files::{self, Documents};
use crate::wire::{OPEN, REFRESH, length};
use crate::devices::{Device,authenticate};
use crate::{
    config::Config,
    http,
    link::Link,
    port::Port,
    session,
    tls,
};
use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use futures_util::future::poll_fn;
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

struct Site {
    cfg: Arc<Config>,
    peers: Vec<Arc<Device>>,
    raw: Arc<Vec<u8>>,
    documents: Documents,

}

async fn web(
    req: ::http::Request<h2::RecvStream>,
    mut reply: h2::server::SendResponse<Bytes>,
    documents: &Documents,
) -> Result<()> {
    let entry = documents.get(req.uri().path());
    let document = entry.map(|d| d.data.clone()).unwrap_or_default();
    let exists = entry.is_some();
    let (status, mut data) = match (req.method().as_str(), exists) {
        ("GET" | "HEAD", true) => (200, document),
        (_, false) => (404, Bytes::new()),
        _ => (405, Bytes::new()),
    };
    let head = req.method() == ::http::Method::HEAD;
    let mut response = ::http::Response::builder()
        .status(status)
        .header(
            "content-type",
            entry
                .map(|d| d.mime.clone())
                .unwrap_or_else(|| ::http::HeaderValue::from_static("application/octet-stream")),
        )
        .header("content-length", data.len());
    if status == 405 {
        response = response.header("allow", "GET, HEAD");
    }
    let mut stream = reply.send_response(response.body(())?, head || data.is_empty())?;
    if head {
        return Ok(());
    }
    while !data.is_empty() {
        stream.reserve_capacity(data.len().min(16384));
        while stream.capacity() == 0 {
            timeout(Duration::from_secs(30), poll_fn(|cx| stream.poll_capacity(cx)))
                .await.context("HTTP response stalled")?
                .context("HTTP stream closed")??;
        }
        let part = data.split_to(data.len().min(stream.capacity()).min(16384));
        stream.send_data(part, data.is_empty())?;
    }
    Ok(())
}

// Treat every POST to / alike until its first complete frame proves possession
// of the credential. Carry already-consumed DATA into the regular stream parser.
async fn opening(
    req: &mut ::http::Request<h2::RecvStream>,
    binding: &[u8; 32],
    peers: &[Arc<Device>],
    vpn_tls: bool,
) -> Result<Option<(Bytes,Arc<Device>)>> {
    if req.method() != ::http::Method::POST || req.uri().path() != "/" {
        return Ok(None);
    }
    let eligible = vpn_tls && http::valid_req(req);
    let stream = req.body_mut();
    let mut prefix = BytesMut::new();
    let read = async {
        while let Some(chunk) = stream.data().await {
            let chunk = chunk?;
            stream.flow_control().release_capacity(chunk.len())?;
            prefix.extend_from_slice(&chunk);
            if eligible && prefix.len() >= 4 {
                if let Ok((kind @ (OPEN | REFRESH), n)) = length(&prefix[..4]) {
                    let role = if kind == OPEN { b'C' } else { b'R' };
                    if prefix.len() >= 4 + n && let Some(device)=authenticate(peers,role,binding,&prefix[4..4+n]) {
                        return Ok(Some((prefix.freeze(),device)));
                    }
                }
            }
            if prefix.len() >= 116 {
                break;
            } // largest legal opening frame
        }
        Ok(None)
    };
    match timeout(Duration::from_secs(3), read).await {
        Ok(result) => result,
        Err(_) => Ok(None), // ordinary HTTP method handling after the bounded body read
    }
}

async fn connection(
    socket: TcpStream,
    conf: Arc<rustls::ServerConfig>,
    site: Arc<Site>,
) -> Result<()> {
    crate::net::limit_h2_socket(&socket)?;
    socket.set_nodelay(true)?;
    let d = Duration::from_secs(5);
    let tls = timeout(d, tokio_rustls::TlsAcceptor::from(conf).accept(socket)).await??;
    let s = tls.get_ref().1;
    ensure!(s.alpn_protocol() == Some(b"h2"), "H2 required");
    let vpn_tls = tls::permits_tunnel(s);
    let binding = s.export_keying_material([0; 32], tls::LABEL, Some(&[]))?;
    let mut conn = timeout(
        d,
        h2::server::Builder::new()
            .max_send_buffer_size(http::H2_SEND_BYTES)
            .max_concurrent_streams(32)
            .handshake::<_, Bytes>(tls),
    )
    .await??;
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            Some(done) = streams.join_next() => { done?; }
            _ = tokio::time::sleep(Duration::from_secs(30)), if streams.is_empty() => return Ok(()),
            stream = conn.accept() => {
                let Some(stream) = stream else {return Ok(())};
                let (req, reply) = stream?;
                let site = site.clone();
                streams.spawn(async move {
                    if let Err(err) = handle(req, reply, binding, site, vpn_tls).await {
                        eprintln!("H2 stream ended: {err}");
                    }
                });
            }
        }
    }
}

async fn handle(
    mut req: ::http::Request<h2::RecvStream>,
    reply: h2::server::SendResponse<Bytes>,
    binding: [u8; 32],
    site: Arc<Site>,
    vpn_tls: bool,
) -> Result<()> {
    if let Some((prefix,device)) = opening(&mut req, &binding, &site.peers, vpn_tls).await? {
        let mut access=device.allowed.subscribe();
        ensure!(*access.borrow_and_update(),"device disabled");
        let (mut link, tx, q) = Link::h2(binding);
        http::h2_tunnel(req, reply, &mut link, tx, q, prefix);
        tokio::select! {
            biased;
            _ = access.changed() => anyhow::bail!("device access changed"),
            result=session::gateway_key(link,device.port.clone(),site.cfg.internet,device.owners.clone(),site.raw.clone(),&device.key)=>result,
        }
    } else {
        web(req, reply, &site.documents).await
    }
}

pub async fn serve(cfg: Arc<Config>, port: Arc<Port>, raw: Vec<u8>) -> Result<()> {
    let peer=Arc::new(Device::new(cfg.secret()?,port,true));
    serve_devices(cfg,vec![peer],raw).await
}
pub(crate) async fn serve_devices(cfg:Arc<Config>,peers:Vec<Arc<Device>>,raw:Vec<u8>)->Result<()> {
    let documents = site_files::load(cfg.public_document.as_deref(), cfg.public_site.as_deref())?;
    let conf = tls::web_server(&cfg)?;
    let listener =
        TcpListener::bind(cfg.listen.context("missing public H2 listen address")?).await?;
    let site = Arc::new(Site {
        cfg,
        peers,
        raw: Arc::new(raw),
        documents,
    });
    let slots = Arc::new(Semaphore::new(32));
    let mut jobs = JoinSet::new();
    println!(
        "{{\"event\":\"listening\",\"port\":{}}}",
        listener.local_addr()?.port()
    );
    loop {
        tokio::select! {
            Some(done) = jobs.join_next() => {done?;}
            socket = listener.accept() => {
                let (socket,_) = socket?;
                if let Ok(slot) = slots.clone().try_acquire_owned() {
                    let (conf, site) = (conf.clone(), site.clone());
                    jobs.spawn(async move {
                        let _slot = slot;
                        if let Err(e) = connection(socket,conf,site).await {eprintln!("public H2 ended: {e}");}
                    });
                }
            }
        }
    }
}
