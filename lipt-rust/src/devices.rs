// SPDX-License-Identifier: MPL-2.0
//! One authenticated device owns one packet port and one independent session lease.
use crate::{
    config::{self, Config},
    port::Port,
    session::Owners,
    wire,
};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

pub(crate) struct Device {
    pub key: Zeroizing<Vec<u8>>,
    pub port: Arc<Port>,
    pub owners: Arc<Owners>,
    pub allowed: watch::Sender<bool>,
    fingerprint: String,
}
impl Device {
    pub fn new(key: Zeroizing<Vec<u8>>, port: Arc<Port>, enabled: bool) -> Self {
        let fingerprint = digest(&SHA256, &key)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Self {
            key,
            port,
            owners: Arc::new(Owners::new()),
            allowed: watch::channel(enabled).0,
            fingerprint,
        }
    }
}
pub(crate) fn authenticate(
    peers: &[Arc<Device>],
    role: u8,
    binding: &[u8; 32],
    proof: &[u8],
) -> Option<Arc<Device>> {
    // Existing clients send a channel-bound proof without a key identifier.
    let mut matched = None;
    for peer in peers {
        if wire::verify(&peer.key, role, binding, proof) && *peer.allowed.borrow() {
            matched = Some(peer.clone());
        }
    }
    matched
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    token: String,
    packet_fd: i32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Startup {
    gateway: Config,
    slots: Vec<Slot>,
    access_file: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Access {
    version: u8,
    enabled: HashSet<String>,
    retired: HashSet<String>,
    #[serde(default, rename = "assignments")]
    _assignments: std::collections::HashMap<String, String>,
}
fn read_access(path: &Path, known: &HashSet<String>) -> Result<Access> {
    let mut data = Vec::new();
    File::open(path)?.take(8193).read_to_end(&mut data)?;
    ensure!(data.len() <= 8192, "access file too large");
    let a: Access = serde_json::from_slice(&data)?;
    ensure!(
        a.version == 1
            && a.enabled.is_disjoint(&a.retired)
            && a.enabled.is_subset(known)
            && a.retired.is_subset(known),
        "invalid device access snapshot"
    );
    Ok(a)
}
fn apply(peers: &[Arc<Device>], access: Option<&Access>, retired: &HashSet<String>) {
    for peer in peers {
        let allowed = access.is_some_and(|a| a.enabled.contains(&peer.fingerprint))
            && !retired.contains(&peer.fingerprint);
        if peer.allowed.send_if_modified(|old| {
            let changed = *old != allowed;
            *old = allowed;
            changed
        }) {
            eprintln!(
                "device {} {}",
                &peer.fingerprint[..12],
                if allowed { "enabled" } else { "disabled" }
            );
        }
    }
}
pub async fn run_multi(data: &[u8]) -> Result<()> {
    let Startup {
        gateway,
        slots,
        access_file,
    } = serde_json::from_slice(data).context("invalid multi-device startup")?;
    ensure!(
        gateway.role == "gateway"
            && gateway.public_h2
            && gateway.internet
            && !gateway.multihop
            && !gateway.utun
            && gateway.profile_source.is_none(),
        "multi-device H2 exit required"
    );
    ensure!(
        (1..=16).contains(&slots.len()) && access_file.is_absolute(),
        "invalid slot capacity or access path"
    );
    let raw = config::decode(&gateway.profile)?;
    let profile = config::check_profile(&raw, &config::decode(&gateway.issuer)?)?;
    gateway.check_routes(&profile)?;
    let mut known = HashSet::new();
    let mut fds = HashSet::new();
    let mut peers = Vec::new();
    for spec in slots {
        let key = Zeroizing::new(config::decode(&spec.token)?);
        ensure!(
            key.len() == 32 && fds.insert(spec.packet_fd),
            "invalid device descriptor"
        );
        let p = Device::new(key, Arc::new(Port::new(spec.packet_fd, false)?), false);
        ensure!(known.insert(p.fingerprint.clone()), "duplicate device key");
        peers.push(Arc::new(p));
    }
    let initial = read_access(&access_file, &known)?;
    let mut retired = initial.retired.clone();
    apply(&peers, Some(&initial), &retired);
    let listener = crate::public_h2::serve_devices(Arc::new(gateway), peers.clone(), raw);
    let monitor = async {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut failed = false;
        loop {
            tick.tick().await;
            match read_access(&access_file, &known) {
                Ok(current) => {
                    retired.extend(current.retired.iter().cloned());
                    apply(&peers, Some(&current), &retired);
                    failed = false;
                }
                Err(e) => {
                    apply(&peers, None, &retired);
                    if !failed {
                        eprintln!("device access unavailable: {e}");
                        failed = true;
                    }
                }
            }
        }
    };
    tokio::select! {r=listener=>r, r=monitor=>r}
}
