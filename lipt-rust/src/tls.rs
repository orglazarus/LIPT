// SPDX-License-Identifier: MPL-2.0
use crate::config::{Config, decode};
use anyhow::{Context, Result};
use rustls::{
    crypto::aws_lc_rs::{self, cipher_suite, kx_group},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use std::sync::Arc;
pub const LABEL: &[u8] = b"EXPORTER-Channel-Binding";
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
    p.kx_groups = vec![kx_group::X25519MLKEM768];
    Arc::new(p)
}
pub fn client(c: &Config, alpn: &str) -> Result<Arc<rustls::ClientConfig>> {
    client_with_root(&c.cert, alpn)
}
pub fn client_with_root(cert: &str, alpn: &str) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(decode(cert)?))?;
    let mut conf = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    conf.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    conf.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(conf))
}
pub fn server(c: &Config, udp: bool) -> Result<Arc<rustls::ServerConfig>> {
    server_with_provider(c, udp, provider())
}

// Ordinary TLS 1.3 clients can access the public document. Tunnel authorization
// separately checks the actual parameters of the established connection.
pub fn web_server(c: &Config) -> Result<Arc<rustls::ServerConfig>> {
    anyhow::ensure!(c.public_h2, "public web TLS requires public H2");
    let mut web = aws_lc_rs::default_provider();
    web.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    server_with_provider(c, false, Arc::new(web))
}

pub fn permits_tunnel(conn: &rustls::ServerConnection) -> bool {
    conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
        && conn.negotiated_cipher_suite().map(|suite| suite.suite())
            == Some(cipher_suite::TLS13_AES_256_GCM_SHA384.suite())
        && conn
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            == Some(kx_group::X25519MLKEM768.name())
}

fn server_with_provider(
    c: &Config,
    udp: bool,
    crypto: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<rustls::ServerConfig>> {
    let key =
        PrivatePkcs8KeyDer::from(decode(c.key.as_deref().context("server key is required")?)?);
    let mut conf = rustls::ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(decode(&c.cert)?)], key.into())?;
    conf.send_tls13_tickets = 0;
    conf.max_early_data_size = 0;
    conf.alpn_protocols = if c.public_h2 {
        anyhow::ensure!(!udp, "public H2 is TCP only");
        vec![b"h2".to_vec()]
    } else {
        vec![
            b"lipt/2".to_vec(),
            if udp { b"h3".to_vec() } else { b"h2".to_vec() },
        ]
    };
    Ok(Arc::new(conf))
}
pub fn initial() -> Result<rustls::quic::Suite> {
    cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|s| s.quic_suite())
        .context("QUIC Initial suite unavailable")
}
pub fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(None)
        .max_concurrent_bidi_streams(4u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .datagram_receive_buffer_size(Some(128 * 1200))
        .datagram_send_buffer_size(128 * 1200);
    Arc::new(t)
}
