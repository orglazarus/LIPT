// SPDX-License-Identifier: MPL-2.0
//! A preconfigured, separately trusted HTTPS origin for public, signed profiles.
use crate::{
    config::{Config, Profile, ProfileSource, check_profile, now},
    tls,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http::{Request, Uri};
use tokio::net::TcpStream;

pub fn uri(url: &str) -> Result<Uri> {
    let u: Uri = url.parse()?;
    ensure!(
        u.scheme_str() == Some("https")
            && u.host().is_some()
            && !u
                .authority()
                .context("missing HTTPS authority")?
                .as_str()
                .contains('@'),
        "profile source must be an absolute HTTPS URL without credentials"
    );
    Ok(u)
}

pub type Driver = h2::client::Connection<tokio_rustls::client::TlsStream<TcpStream>, Bytes>;
pub async fn connect(u: &Uri, ca_der: &str) -> Result<(h2::client::SendRequest<Bytes>, Driver)> {
    let host = u
        .host()
        .context("missing HTTPS host")?
        .trim_matches(['[', ']']);
    let tcp = TcpStream::connect((host, u.port_u16().unwrap_or(443))).await?;
    handshake(tcp, host, ca_der).await
}

pub async fn handshake(
    tcp: TcpStream,
    host: &str,
    ca_der: &str,
) -> Result<(h2::client::SendRequest<Bytes>, Driver)> {
    tcp.set_nodelay(true)?;
    let connector = tokio_rustls::TlsConnector::from(tls::client_with_root(ca_der, "h2")?);
    let tls = connector.connect(host.to_owned().try_into()?, tcp).await?;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(b"h2"),
        "HTTPS origin did not negotiate H2"
    );
    Ok(h2::client::handshake(tls).await?)
}

pub async fn read(
    sender: h2::client::SendRequest<Bytes>,
    u: &Uri,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut sender = sender.ready().await?;
    let (response, _stream) = sender.send_request(Request::get(u.clone()).body(())?, true)?;
    let response = response.await?;
    ensure!(
        response.status() == 200,
        "HTTPS origin returned {}",
        response.status()
    );
    let declared = response
        .headers()
        .get("content-length")
        .map(|n| n.to_str()?.parse::<usize>().map_err(anyhow::Error::from))
        .transpose()?;
    ensure!(declared.is_none_or(|n| n <= limit), "HTTPS body too large");
    let mut body = response.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk: Bytes = chunk?;
        ensure!(chunk.len() <= limit - raw.len(), "HTTPS body too large");
        raw.extend_from_slice(&chunk);
        body.flow_control().release_capacity(chunk.len())?;
    }
    ensure!(
        declared.is_none_or(|n| n == raw.len()),
        "incomplete HTTPS body"
    );
    Ok(raw)
}

/// A normal H2 GET. No tunnel credentials, redirects or system proxy are used.
pub async fn get(u: &Uri, ca_der: &str, limit: usize) -> Result<Vec<u8>> {
    let (sender, conn) = connect(u, ca_der).await?;
    tokio::select! {
        biased;
        res = read(sender,u,limit) => res,
        res = conn => { res?; bail!("HTTPS connection closed before response") }
    }
}

pub(crate) async fn newer(
    c: &Config,
    source: &ProfileSource,
    previous: &Profile,
    issuer: &[u8],
) -> Result<(Vec<u8>, Profile)> {
    let raw = get(&uri(&source.url)?, &source.ca_der, 32768).await?;
    let profile = check_profile(&raw, issuer)?;
    c.check_routes(&profile)?;
    ensure!(
        profile.generation > previous.generation,
        "profile generation did not advance"
    );
    ensure!(profile.expires > now()?, "new profile expired");
    Ok((raw, profile))
}
