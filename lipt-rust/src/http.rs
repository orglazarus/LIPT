// SPDX-License-Identifier: MPL-2.0
use crate::h2_padding;
use crate::{link::*, wire::*};
use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::future::poll_fn;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncRead, AsyncWrite};

pub(crate) const H2_SEND_BYTES: usize = 16 * 1024;
const H2_WINDOW: u32 = 96 * 1024;

fn request(name: &str) -> Result<http::Request<()>> {
    Ok(http::Request::post(format!("https://{name}/"))
        .header("content-type", "application/octet-stream")
        .body(())?)
}
fn response() -> Result<http::Response<()>> {
    Ok(http::Response::builder()
        .status(200)
        .header("content-type", "application/octet-stream")
        .body(())?)
}
pub(crate) fn valid_req<T>(r: &http::Request<T>) -> bool {
    r.method() == "POST"
        && r.uri().path() == "/"
        && r.uri().scheme_str() == Some("https")
        && r.headers()
            .get("content-type")
            .is_some_and(|x| x == "application/octet-stream")
}
fn valid_resp<T>(r: &http::Response<T>) -> bool {
    r.status() == 200
        && r.headers()
            .get("content-type")
            .is_some_and(|x| x == "application/octet-stream")
}
async fn h2_read(mut r: h2::RecvStream, tx: Input, padding: bool, prefix: Bytes) -> Result<()> {
    let mut parser = Parser::new();
    parser.feed_h2(&prefix, &tx, padding).await?;
    while let Some(data) = r.data().await {
        let b = data?;
        parser.feed_h2(&b, &tx, padding).await?;
        r.flow_control().release_capacity(b.len())?
    }
    bail!("HTTP/2 EOF")
}
async fn h2_write(
    mut stream: h2::SendStream<Bytes>,
    raw: Option<Write>,
    mut q: Writes,
    padding: Arc<AtomicBool>,
) -> Result<()> {
    // Only the client opens this body without a prefetched ACCEPT or PROFILE.
    let coalesce = cfg!(feature = "client-h2-coalescing") && raw.is_none();
    let mut first = raw;
    loop {
        let cmd = match first.take() {
            Some(f) => f,
            None => q.next().await?,
        };
        let mut batch = BytesMut::with_capacity(4 + cmd.frame.1.len());
        cmd.frame.encode_into(&mut batch);
        let mut pending = vec![cmd];
        if pending[0].frame.0 == IP {
            // Leave room for a maximum-sized IP frame within one default H2 DATA payload.
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1);
            while batch.len() + 1284 <= 16 * 1024 {
                let next = match q.ready_ip() {
                    Some(data) => data,
                    None if coalesce => match tokio::time::timeout_at(deadline, q.next()).await {
                        Ok(next) => next?,
                        Err(_) => break,
                    },
                    None => break,
                };
                if next.frame.0 != IP {
                    first = Some(next);
                    break;
                }
                next.frame.encode_into(&mut batch);
                pending.push(next);
            }
            if padding.load(Ordering::Acquire) {
                h2_padding::append(&mut batch)?;
            }
        }
        let mut b = batch.freeze();
        while b.has_remaining() {
            stream.reserve_capacity(b.len());
            while stream.capacity() == 0 {
                poll_fn(|cx| stream.poll_capacity(cx))
                    .await
                    .context("HTTP/2 closed")??;
            }
            let part = b.split_to(b.len().min(stream.capacity()));
            stream.send_data(part, false)?;
        }
        for written in pending {
            written.complete();
        }
    }
}
pub async fn h2<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: T,
    name: Option<&str>,
    link: &mut Link,
    tx: Input,
    q: Writes,
) -> Result<()> {
    if let Some(n) = name {
        let mut builder = h2::client::Builder::new();
        builder.max_send_buffer_size(H2_SEND_BYTES);
        if cfg!(feature = "large-h2-window") {
            // Both connection and stream credit bound outstanding response data.
            let window = H2_WINDOW;
            builder
                .initial_window_size(window)
                .initial_connection_window_size(window);
        }
        let (sender, conn) = builder.handshake(io).await?;
        link.task(&tx, async move {
            conn.await?;
            bail!("h2 driver ended")
        });
        let mut sender = sender.ready().await?;
        let mut req = request(n)?;
        req.headers_mut().insert(
            h2_padding::HEADER,
            http::HeaderValue::from_static(h2_padding::VERSION),
        );
        let (resp, body) = sender.send_request(req, false)?;
        let padding = Arc::new(AtomicBool::new(false));
        let negotiated = padding.clone();
        let sink = tx.clone();
        link.task(&tx, async move {
            let r = resp.await?;
            ensure!(valid_resp(&r), "HTTP/2 declined");
            let enabled = r
                .headers()
                .get(h2_padding::HEADER)
                .is_some_and(|v| v == h2_padding::VERSION);
            negotiated.store(enabled, Ordering::Release);
            h2_read(r.into_body(), sink, enabled, Bytes::new()).await
        });
        link.task(&tx, h2_write(body, None, q, padding));
    } else {
        let mut conn = h2::server::Builder::new().max_send_buffer_size(H2_SEND_BYTES).handshake(io).await?;
        let (req, mut respond) = conn.accept().await.context("missing request")??;
        if !valid_req(&req) {
            respond.send_response(http::Response::builder().status(404).body(())?, true)?;
            bail!("unexpected HTTP/2 request")
        }
        link.task(&tx, async move {
            if let Some(additional) = conn.accept().await {
                additional?;
                bail!("extra request")
            }
            bail!("h2 driver ended")
        });
        h2_tunnel(req, respond, link, tx, q, Bytes::new());
    }
    Ok(())
}

pub(crate) fn h2_tunnel(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    link: &mut Link,
    tx: Input,
    mut q: Writes,
    prefix: Bytes,
) {
    let enabled = req
        .headers()
        .get(h2_padding::HEADER)
        .is_some_and(|v| v == h2_padding::VERSION);
    link.task(&tx, h2_read(req.into_body(), tx.clone(), enabled, prefix));
    link.task(&tx, async move {
        let first = q.next().await?;
        ensure!(
            matches!(first.frame.0, ACCEPT | PROFILE),
            "invalid first response"
        );
        let mut resp = response()?;
        if enabled {
            resp.headers_mut().insert(
                h2_padding::HEADER,
                http::HeaderValue::from_static(h2_padding::VERSION),
            );
        }
        let body = respond.send_response(resp, false)?;
        h2_write(body, Some(first), q, Arc::new(AtomicBool::new(enabled))).await
    });
}

pub async fn h3(
    conn: quinn::Connection,
    name: Option<&str>,
    link: &mut Link,
    tx: Input,
    mut q: Writes,
) -> Result<()> {
    let io = h3_quinn::Connection::new(conn);
    if let Some(n) = name {
        let (mut driver, mut sender) = h3::client::new(io).await?;
        let stream = sender.send_request(request(n)?).await?;
        let (mut w, mut r) = stream.split();
        link.task(&tx, async move {
            let _sender = sender;
            Err(driver.wait_idle().await.into())
        });
        let sink = tx.clone();
        link.task(&tx, async move {
            ensure!(valid_resp(&r.recv_response().await?), "HTTP/3 declined");
            let mut parser = Parser::new();
            while let Some(mut chunk) = r.recv_data().await? {
                let b = chunk.copy_to_bytes(chunk.remaining());
                parser.feed(&b, &sink).await?
            }
            bail!("HTTP/3 EOF")
        });
        link.task(&tx, async move {
            loop {
                let cmd = q.next().await?;
                w.send_data(Bytes::from(cmd.frame.wire())).await?;
                cmd.complete()
            }
        });
    } else {
        let mut driver = h3::server::Connection::new(io).await?;
        let (req, mut stream) = driver
            .accept()
            .await?
            .context("missing HTTP/3 request")?
            .resolve_request()
            .await?;
        if !valid_req(&req) {
            stream
                .send_response(http::Response::builder().status(404).body(())?)
                .await?;
            stream.finish().await?;
            bail!("unexpected HTTP/3 request")
        }
        let (mut w, mut r) = stream.split();
        link.task(&tx, async move {
            ensure!(driver.accept().await?.is_none(), "extra HTTP/3 request");
            bail!("h3 driver ended")
        });
        let sink = tx.clone();
        link.task(&tx, async move {
            let mut parser = Parser::new();
            while let Some(mut chunk) = r.recv_data().await? {
                let b = chunk.copy_to_bytes(chunk.remaining());
                parser.feed(&b, &sink).await?
            }
            bail!("HTTP/3 EOF")
        });
        link.task(&tx, async move {
            let mut first = true;
            loop {
                let cmd = q.next().await?;
                if first {
                    ensure!(
                        matches!(cmd.frame.0, ACCEPT | PROFILE),
                        "invalid first response"
                    );
                    w.send_response(response()?).await?;
                    first = false
                }
                w.send_data(Bytes::from(cmd.frame.wire())).await?;
                cmd.complete()
            }
        });
    }
    Ok(())
}
