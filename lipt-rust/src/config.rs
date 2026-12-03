// SPDX-License-Identifier: MPL-2.0
use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
pub struct Config {
    pub role: String,
    pub packet_fd: i32,
    #[serde(default)]
    pub utun: bool,
    pub listen: Option<SocketAddr>,
    pub cert: String,
    pub key: Option<String>,
    pub token: String,
    pub issuer: String,
    pub profile: String,
    pub cache: Option<PathBuf>,
    #[serde(default)]
    pub public_h2: bool,
    #[serde(default)]
    pub multihop: bool,
    pub relay_exit: Option<SocketAddr>,
    pub relay_master: Option<String>,
    #[serde(default)]
    pub internet: bool,
    pub public_site: Option<PathBuf>,
    pub public_document: Option<PathBuf>,
    pub profile_source: Option<ProfileSource>,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_ms: u64,
    pub idle_probe_max_ms: Option<u64>,
    #[serde(skip)]
    pub packet_policy: Option<crate::policy::Policy>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSource {
    pub url: String,
    pub ca_der: String,
}
fn default_timeout() -> u64 {
    1000
}
fn default_heartbeat() -> u64 {
    5000
}
pub fn decode(s: &str) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(s)?)
}
impl Config {
    pub fn check_routes(&self, p: &Profile) -> Result<()> {
        ensure!(
            !self.public_h2 || p.routes.iter().all(|r| r.mode == "tcp" && r.alpn == "h2"),
            "public H2 profile contains a non-H2 route"
        );
        ensure!(!self.multihop || self.public_h2 && !p.chains.is_empty() && self.profile_source.is_none(),
                "incompatible profile: multihop requires signed chains and offline route selection");
        for ch in &p.chains {
            ensure!(decode(&ch.cert)? != decode(&self.cert)?, "entry and exit trust must differ");
            crate::tls::client_with_root(&ch.cert,"h2")?;
        }
        Ok(())
    }
    pub fn secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        let k = Zeroizing::new(decode(&self.token)?);
        ensure!(k.len() == 32, "secret length");
        Ok(k)
    }
}
#[derive(Deserialize, Clone, PartialEq, Eq)]
pub struct Route {
    pub ip: IpAddr,
    pub port: u16,
    pub name: String,
    pub mode: String,
    pub alpn: String,
}
impl Route {
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub entry: SocketAddr,
    pub name: String,
    pub cert: String,
    pub exit: usize,
}
pub const CLIENT_ABI: u16 = 2;
#[derive(Deserialize, PartialEq, Eq)]
pub struct Profile {
    pub version: u8,
    pub generation: u64,
    pub expires: i64,
    pub routes: Vec<Route>,
    pub min_client_abi: Option<u16>,
    #[serde(default)]
    pub chains: Vec<Chain>,
}
#[derive(Deserialize)]
struct Envelope {
    body: String,
    sig: String,
}
pub fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}
pub fn check_profile(raw: &[u8], issuer: &[u8]) -> Result<Profile> {
    ensure!(raw.len() <= 32768, "profile too large");
    let e: Envelope = serde_json::from_slice(raw).context("profile envelope")?;
    ensure!(e.body.is_ascii(), "non-ASCII profile");
    let msg = [b"LIPT/2 profile\0".as_slice(), e.body.as_bytes()].concat();
    UnparsedPublicKey::new(&ML_DSA_65, issuer)
        .verify(&msg, &decode(&e.sig)?)
        .map_err(|_| anyhow::anyhow!("profile signature rejected"))?;
    let body: serde_json::Value = serde_json::from_str(&e.body)?;
    ensure!(matches!(body["version"].as_u64(),Some(2|3)), "incompatible profile format");
    let p: Profile = serde_json::from_str(&e.body)?;
    match p.version {
        2 => ensure!(p.min_client_abi.is_none() && p.chains.is_empty(), "incompatible v2 extensions"),
        3 => {
            ensure!(p.min_client_abi.is_some_and(|v| (2..=CLIENT_ABI).contains(&v)), "incompatible minimum client ABI");
            ensure!(body.as_object().is_some_and(|o|o.len()==6) && (1..=8).contains(&p.chains.len()), "invalid chain profile");
            for ch in &p.chains {
                let exit=p.routes.get(ch.exit).context("unknown chain exit")?;
                ensure!(exit.mode=="tcp" && exit.alpn=="h2" && ch.entry!=exit.addr() && ch.entry.port()!=0 &&
                    ch.name.is_ascii() && !ch.name.is_empty() && ch.cert.len()<=8192,"invalid H2 chain");
            }
        }
        _=>unreachable!(),
    }
    ensure!(
        p.generation > 0 && (1..=16).contains(&p.routes.len()),
        "invalid profile"
    );
    for r in &p.routes {
        ensure!(
            r.port != 0
                && !r.name.is_empty()
                && r.name.is_ascii()
                && matches!(
                    (r.mode.as_str(), r.alpn.as_str()),
                    ("udp", "h3" | "lipt/2") | ("tcp", "h2" | "lipt/2")
                ),
            "invalid route"
        );
    }
    Ok(p)
}
