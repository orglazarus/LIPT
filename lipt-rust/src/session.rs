// SPDX-License-Identifier: MPL-2.0
use crate::{config::Config, link::Link, net::IdentityRejected, port::Port, wire::*};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use tokio::{
    sync::{Mutex, Notify, watch},
    time::{Duration as D, Instant, sleep_until, timeout},
};

pub struct Owners {
    next: AtomicU64,
    active: watch::Sender<u64>,
    lease: Mutex<()>,
}
impl Owners {
    pub fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
            active: watch::channel(0).0,
            lease: Mutex::new(()),
        }
    }
}
pub async fn gateway(
    l: Link,
    port: Arc<Port>,
    cfg: Arc<Config>,
    owners: Arc<Owners>,
    profile: Arc<Vec<u8>>,
) -> Result<()> {
    gateway_key(l,port,cfg.internet,owners,profile,&cfg.secret()?).await
}
pub(crate) async fn gateway_key(mut l: Link, port: Arc<Port>, internet:bool,
    owners:Arc<Owners>,profile:Arc<Vec<u8>>,k:&[u8])->Result<()> {
    let d = D::from_secs(3);
    let first = timeout(d, l.recv())
        .await
        .context("gateway waiting for OPEN")??;
    let role = match first.0 {
        OPEN => b'C',
        REFRESH => b'R',
        _ => return Ok(()),
    };
    if !verify(k, role, &l.binding, &first.1) {
        return Ok(());
    }
    if first.0 == REFRESH {
        timeout(d, l.send(PROFILE, Bytes::copy_from_slice(&profile))).await??;
        ensure!(
            timeout(d, l.recv()).await??.0 == ACK,
            "refresh acknowledgement"
        );
        return Ok(());
    }
    let generation = owners.next.fetch_add(1, Ordering::Relaxed);
    timeout(d, l.send(ACCEPT, proof(k, b'S', &l.binding)?))
        .await
        .context("gateway writing ACCEPT")??;
    let ping = timeout(d, l.recv())
        .await
        .context("gateway waiting for readiness PING")??;
    ensure!(ping.0 == PING, "expected readiness probe");
    ensure!(
        owners.active.send_if_modified(|active| {
            if generation > *active {
                *active = generation;
                true
            } else {
                false
            }
        }),
        "stale session"
    );
    let _lease = owners.lease.lock().await;
    let mut version = owners.active.subscribe();
    ensure!(
        *version.borrow_and_update() == generation,
        "superseded during handover"
    );
    timeout(d, l.send(PONG, ping.1))
        .await
        .context("gateway writing readiness PONG")??;
    let outbound = forward_from_port(&port, l.sender.clone(), false, internet, d, None, None);
    let inbound = async {
        loop {
            let frame = l.recv().await?;
            match frame.0 {
                PING => timeout(d, l.send(PONG, frame.1))
                    .await
                    .context("gateway writing PONG")??,
                IP => {
                    ensure!(
                        packet_allowed(&frame.1, true, internet)?,
                        "source or destination rejected"
                    );
                    timeout(d, port.send(&frame.1))
                        .await
                        .context("gateway writing TUN")??;
                }
                _ => bail!("unexpected gateway frame"),
            }
        }
    };
    tokio::select! {
        biased;
        _ = version.changed() => bail!("session superseded"),
        res = inbound => res,
        res = outbound => res,
    }
}

#[derive(Default)]
struct Activity {
    bytes: AtomicU64,
    parked: AtomicBool,
    wake: Notify,
}

impl Activity {
    fn count(&self) -> u64 { self.bytes.load(Ordering::SeqCst) }

    fn sent(&self, n: u64) {
        self.bytes.fetch_add(n, Ordering::SeqCst);
        if self.parked.load(Ordering::SeqCst) && self.parked.swap(false, Ordering::SeqCst) {
            self.wake.notify_one();
        }
    }

    fn park_if_unchanged(&self, snapshot: u64) -> bool {
        // Arm before checking again so a packet racing with the idle transition wakes it.
        self.parked.store(true, Ordering::SeqCst);
        if self.count() == snapshot { return true; }
        self.parked.store(false, Ordering::SeqCst);
        false
    }
}

// A full HTTP/2 send window must not prevent consuming the peer's receive window.
async fn forward_from_port(
    port: &Port,
    sender: crate::link::Sender,
    upstream: bool,
    internet: bool,
    d: D,
    counter: Option<&Activity>,
    policy: Option<&crate::policy::Policy>,
) -> Result<()> {
    loop {
        let packet = port.recv().await?;
        if !packet_allowed(&packet, upstream, internet)? {
            continue;
        }
        if policy.is_some_and(|p| p.blocks(&packet)) {
            continue;
        }
        let size = packet.len() as u64;
        let admitted = timeout(d.max(D::from_secs(15)), sender.queue_ip(packet))
            .await
            .context("IP writer stalled waiting for carrier capacity")??;
        if !admitted { continue; }
        if let Some(total) = counter {
            total.sent(size);
        }
    }
}
pub async fn client(mut l: Link, port: &Port, c: &Config, index: usize) -> Result<()> {
    let k = c.secret()?;
    let d = D::from_millis(c.timeout_ms);
    let reply = timeout(d, async {
        l.send(OPEN, proof(&k, b'C', &l.binding)?).await?;
        l.recv().await
    })
    .await
    .context("client OPEN/ACCEPT")??;
    if reply.0 != ACCEPT || !verify(&k, b'S', &l.binding, &reply.1) {
        return Err(IdentityRejected.into());
    }
    let initial = Bytes::from(random(32 + choose(65)?)?);
    timeout(d, async {
        loop {
            l.send(PING, initial.clone()).await?;
            let retry = d.div_f32(3.0).min(D::from_millis(200));
            let end = Instant::now() + retry;
            loop {
                match tokio::time::timeout_at(end, l.recv()).await {
                    Err(_) => break,
                    Ok(f) => {
                        let f = f?;
                        match f.0 {
                            PONG if f.1 == initial => return Ok::<_, anyhow::Error>(()),
                            PONG => {}
                            IP => {
                                ensure!(
                                    packet_allowed(&f.1, false, c.internet)?,
                                    "invalid downstream IP"
                                );
                                port.send(&f.1).await?
                            }
                            _ => bail!("invalid startup frame"),
                        }
                    }
                }
            }
        }
    })
    .await
    .context("client readiness PING/PONG")??;
    #[cfg(target_os="android")] crate::android::state(true);
    println!("{{\"event\":\"ready\",\"route\":{index}}}");
    let beat = D::from_millis(c.heartbeat_ms);
    let jitter = || -> Result<D> { Ok(beat.mul_f64(0.8 + choose(201)? as f64 / 500.0)) };
    let mut interval = jitter()?;
    let mut due = Instant::now() + interval;
    let mut last_ip = Instant::now();
    let mut last_proof = last_ip;
    let mut pending = None;
    let mut preceding = None;
    let mut misses = 0;
    let total = Activity::default();
    let mut verified_bytes = (0, 0);
    let mut resume_check = false;
    let idle_limit = (beat * 6).min(D::from_millis(c.idle_probe_max_ms.unwrap_or(30_000)));
    let idle_deadline = |from: Instant| -> Result<Instant> {
        Ok(from + idle_limit.mul_f64((70 + choose(31)?) as f64 / 100.0))
    };
    let mut idle_due = idle_deadline(last_proof)?;
    let mut rx_bytes = 0u64;
    let outbound = forward_from_port(
        port,
        l.sender.clone(),
        true,
        c.internet,
        d,
        Some(&total),
        c.packet_policy.as_ref(),
    );
    let mut stats = tokio::time::interval(D::from_secs(1));
    stats.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let inbound = async {
        loop {
            tokio::select! {
                _ = stats.tick(), if c.internet => {
                    let tx_bytes = total.count();
                    #[cfg(target_os="android")]
                    unsafe { crate::android::lipt_android_sample(tx_bytes as i64,rx_bytes as i64) };
                    println!("{{\"event\":\"traffic\",\"up\":{tx_bytes},\"down\":{rx_bytes}}}");
                }
                _ = total.wake.notified() => {
                    if pending.is_none() {
                        resume_check = true;
                        due = Instant::now();
                    }
                }
                _ = sleep_until(due) => {
                    let now = Instant::now();
                    if pending.is_some() {
                        preceding = pending.take();
                        misses += 1;
                        ensure!(misses < 2, "data carrier health timeout");
                    }
                    let tx_bytes = total.count();
                    #[cfg(target_os="android")]
                    unsafe { crate::android::lipt_android_sample(tx_bytes as i64,rx_bytes as i64) };
                    if c.public_h2 && !c.multihop && !resume_check && misses == 0
                        && (tx_bytes, rx_bytes) == verified_bytes && now < idle_due
                        && total.park_if_unchanged(tx_bytes)
                    {
                        due = idle_due;
                        continue;
                    }
                    total.parked.store(false, Ordering::SeqCst);
                    if !resume_check && misses == 0 && now-last_ip < interval && now-last_proof < beat*3 {
                        interval = jitter()?;
                        due = now + interval;
                        continue;
                    }
                    resume_check = false;
                    let probe = Bytes::from(random(8+choose(25)?)?);
                    timeout(d, l.send(PING, probe.clone())).await??;
                    pending = Some(probe);
                    due = Instant::now() + d;
                }
                frame = l.recv() => {
                    let frame = frame?;
                    match frame.0 {
                        PONG => {
                            if pending.as_ref() == Some(&frame.1) || preceding.as_ref() == Some(&frame.1) {
                                preceding = None;
                                pending = None;
                                misses = 0;
                                verified_bytes = (total.count(), rx_bytes);
                                last_proof = Instant::now();
                                idle_due = idle_deadline(last_proof)?;
                                interval = jitter()?;
                                due = last_proof + interval;
                            }
                        }
                        IP => {
                            ensure!(packet_allowed(&frame.1, false, c.internet)?, "invalid downstream IP");
                            timeout(d, port.send(&frame.1)).await??;
                            last_ip = Instant::now();
                            rx_bytes += frame.1.len() as u64;
                            if total.parked.swap(false, Ordering::SeqCst) && pending.is_none() {
                                resume_check = true;
                                due = last_ip;
                            }
                        }
                        _ => bail!("unexpected client frame"),
                    }
                }
            }
        }
    };
    tokio::select! {
        res = inbound => res,
        res = outbound => res,
    }
}
