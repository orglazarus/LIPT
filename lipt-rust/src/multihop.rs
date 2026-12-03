// SPDX-License-Identifier: MPL-2.0
//! Authenticated H2 CONNECT to a fixed exit, carrying a second, independent TLS session.
use crate::{
    config::{Chain, Config, Route, decode},
    link::Link,
    net, tls,
};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::future::poll_fn;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

const BINDING: &[u8] = b"EXPORTER-LIPT-H2-Relay-v1";
const DEADLINE: Duration = Duration::from_secs(6);

fn auth_input(binding: &[u8; 32], target: SocketAddr) -> Vec<u8> {
    [binding.as_slice(), target.to_string().as_bytes()].concat()
}

async fn bridge<T: AsyncRead + AsyncWrite + Unpin>(
    io: T,
    mut recv: h2::RecvStream,
    mut send: h2::SendStream<Bytes>,
) -> Result<()> {
    let (mut r, mut w) = tokio::io::split(io);
    let incoming = async {
        while let Some(chunk) = recv.data().await {
            let data = chunk?;
            w.write_all(&data).await?;
            recv.flow_control().release_capacity(data.len())?;
        }
        w.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let outgoing = async {
        let mut buf = [0u8; 16384];
        loop {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                send.send_data(Bytes::new(), true)?;
                break;
            }
            let mut data = Bytes::copy_from_slice(&buf[..n]);
            while !data.is_empty() {
                send.reserve_capacity(data.len());
                while send.capacity() == 0 {
                    poll_fn(|cx| send.poll_capacity(cx))
                        .await
                        .context("relay stream closed")??;
                }
                send.send_data(data.split_to(data.len().min(send.capacity())), false)?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(incoming, outgoing)?;
    Ok(())
}

pub async fn dial(c: &Config, chain: &Chain, exit: &Route) -> Result<Link> {
    let tcp = net::outer_tcp(c, chain.entry).await?;
    let outer = net::connect_tls(
        tcp,
        &chain.name,
        tls::client_with_root(&chain.cert, "h2")?,
        b"h2",
    )
    .await?;
    let binding = outer
        .get_ref()
        .1
        .export_keying_material([0; 32], BINDING, None)?;
    let root = zeroize::Zeroizing::new(decode(
        c.relay_master
            .as_deref()
            .context("missing independent entry credential")?,
    )?);
    ensure!(
        root.len() == 32 && root.as_slice() != c.secret()?.as_slice(),
        "entry credential must be independent"
    );
    let delegated = crate::relay_key::derive(&root, &decode(&chain.cert)?);
    let auth = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, delegated.as_ref()),
        &auth_input(&binding, exit.addr()),
    );
    let (sender, driver) = h2::client::handshake(outer).await?;
    // Dropping an incomplete dial or a completed Link cancels every outer task.
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        driver.await?;
        Ok::<_, anyhow::Error>(())
    });
    let mut proxy_auth = http::HeaderValue::from_str(&STANDARD.encode(auth.as_ref()))?;
    proxy_auth.set_sensitive(true);
    let request = http::Request::connect(exit.addr().to_string())
        .header("proxy-authorization", proxy_auth)
        .body(())?;
    let (response, send) = sender.ready().await?.send_request(request, false)?;
    let response = response.await?;
    ensure!(response.status() == 200, "entry declined exit");
    let (inner, carrier) = tokio::io::duplex(65536);
    tasks.spawn(bridge(carrier, response.into_body(), send));
    let mut link = net::client_link(c, exit, inner).await?;
    link.jobs.spawn(async move {
        if let Some(Ok(Err(err))) = tasks.join_next().await {
            eprintln!("relay ended: {err}");
        }
    });
    Ok(link)
}

async fn accept(
    socket: TcpStream,
    conf: Arc<rustls::ServerConfig>,
    target: SocketAddr,
    key: Arc<hmac::Key>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let tls = timeout(
        DEADLINE,
        tokio_rustls::TlsAcceptor::from(conf).accept(socket),
    )
    .await??;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(b"h2"),
        "relay requires H2"
    );
    let binding = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], BINDING, None)?;
    let mut conn = timeout(
        DEADLINE,
        h2::server::Builder::new()
            .max_concurrent_streams(1)
            .handshake(tls),
    )
    .await??;
    let (req, mut reply) = timeout(DEADLINE, conn.accept())
        .await?
        .context("no relay request")??;
    let valid = req.method() == http::Method::CONNECT
        && req
            .uri()
            .authority()
            .is_some_and(|a| a.as_str() == target.to_string())
        && req
            .headers()
            .get("proxy-authorization")
            .and_then(|x| STANDARD.decode(x.as_bytes()).ok())
            .is_some_and(|tag| hmac::verify(&key, &auth_input(&binding, target), &tag).is_ok());
    let serve = async move {
        ensure!(valid, "relay authorization rejected");
        let exit = timeout(DEADLINE, TcpStream::connect(target)).await??;
        exit.set_nodelay(true)?;
        let send = reply.send_response(http::Response::builder().status(200).body(())?, false)?;
        bridge(exit, req.into_body(), send).await
    };
    tokio::select! {
        result=serve=>result,
        extra=conn.accept()=>{if let Some(req)=extra {req?;anyhow::bail!("additional relay stream");} Ok(())}
    }
}

pub async fn serve(c: Config) -> Result<()> {
    let target = c.relay_exit.context("relay needs a fixed exit")?;
    ensure!(
        c.public_h2 && target.port() != 0,
        "invalid relay configuration"
    );
    let key = Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &c.secret()?));
    let conf = tls::server(&c, false)?;
    let listener = TcpListener::bind(c.listen.context("missing relay listen address")?).await?;
    println!(
        "{{\"event\":\"listening\",\"port\":{}}}",
        listener.local_addr()?.port()
    );
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            Some(done)=jobs.join_next()=>{done?;},
            conn=listener.accept(), if jobs.len()<32=>{
                let (socket,_)=conn?;
                let conf=conf.clone(); let key=key.clone();
                jobs.spawn(async move {if let Err(e)=accept(socket,conf,target,key).await {eprintln!("relay session ended: {e}");}});
            }
        }
    }
}
