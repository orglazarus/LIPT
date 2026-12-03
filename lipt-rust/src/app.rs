// SPDX-License-Identifier: MPL-2.0
use crate::{config::*, net, port::Port, session, wire::*};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use std::{fs, io::Write, sync::Arc};
use tokio::{
    net::TcpListener,
    sync::Semaphore,
    task::JoinSet,
    time::{Duration as D, timeout},
};

pub async fn serve(c: Arc<Config>, port: Arc<Port>, raw: Vec<u8>) -> Result<()> {
    let owners = Arc::new(session::Owners::new());
    let slots = Arc::new(Semaphore::new(32));
    let listener = TcpListener::bind(c.listen.context("missing listen address")?).await?;
    let addr = listener.local_addr()?;
    let endpoint = net::quic_server(&c, addr)?;
    let tls = crate::tls::server(&c, false)?;
    let raw = Arc::new(raw);
    println!("{{\"event\":\"listening\",\"port\":{}}}", addr.port());
    let mut jobs = JoinSet::new();
    loop {
        let cfg = c.clone();
        let owners = owners.clone();
        let port = port.clone();
        let profile = raw.clone();
        tokio::select! {
            Some(result) = jobs.join_next() => { result?; }
            tcp = listener.accept() => {
                let (socket, _) = tcp?;
                if let Ok(slot) = slots.clone().try_acquire_owned() {
                    let tls = tls.clone();
                    jobs.spawn(async move {
                        let _slot = slot;
                        let result = async {
                            let link = timeout(D::from_secs(4), net::tcp_server(socket,tls)).await??;
                            session::gateway(link, port, cfg, owners, profile).await
                        }.await;
                        if let Err(error) = result { eprintln!("TCP session ended: {error}"); }
                    });
                }
            }
            incoming = endpoint.accept() => {
                let incoming = incoming.context("QUIC listener stopped")?;
                if let Ok(slot) = slots.clone().try_acquire_owned() {
                    jobs.spawn(async move {
                        let _slot = slot;
                        let result = async {
                            let handshake = async { net::quic_link(incoming.await?, None).await };
                            let link = timeout(D::from_secs(4), handshake).await??;
                            session::gateway(link, port, cfg, owners, profile).await
                        }.await;
                        if let Err(error) = result { eprintln!("QUIC session ended: {error}"); }
                    });
                } else {
                    incoming.refuse();
                }
            }
        }
    }
}
async fn update(c: &Config, p: &Profile, issuer: &[u8]) -> Result<(Vec<u8>, Profile)> {
    for r in &p.routes {
        let res = timeout(D::from_secs(2), async {
            let mut l = net::dial(c, r).await?;
            l.send(REFRESH, proof(&c.secret()?, b'R', &l.binding)?)
                .await?;
            let f = l.recv().await?;
            ensure!(f.0 == PROFILE, "invalid refresh response");
            let new = check_profile(&f.1, issuer)?;
            ensure!(
                new.generation > p.generation && new.expires > now()?,
                "stale recovery profile"
            );
            l.send(ACK, Bytes::new()).await?;
            Ok::<_, anyhow::Error>((f.1.to_vec(), new))
        })
        .await;
        match res {
            Ok(Ok(v)) => return Ok(v),
            Ok(Err(e)) if e.is::<net::IdentityRejected>() => return Err(e),
            _ => continue,
        }
    }
    bail!("profile recovery failed")
}
pub(crate) fn store(c: &Config, raw: &[u8], profile: &Profile, issuer: &[u8]) -> Result<()> {
    if let Some(path) = &c.cache {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_name)?;
        lock.lock()?;
        match fs::read(path) {
            Ok(previous) => {
                let old = check_profile(&previous, issuer)?;
                ensure!(
                    profile.generation >= old.generation,
                    "cache generation advanced concurrently"
                );
                if profile.generation == old.generation {
                    ensure!(profile == &old, "profile version conflict");
                    return Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut f = tempfile::NamedTempFile::new_in(parent)?;
        f.write_all(raw)?;
        f.as_file().sync_all()?;
        f.persist(path)?;
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}
pub async fn run(c: Config) -> Result<()> {
    ensure!(
        c.timeout_ms >= 30 && c.timeout_ms <= 60000 && (30..=3600000).contains(&c.heartbeat_ms),
        "invalid timers"
    );
    if c.role=="relay" {return crate::multihop::serve(c).await;}
    ensure!(c.idle_probe_max_ms.is_none_or(|ms| ms <= 30_000), "idle probe limit exceeds 30 seconds");
    let _ = c.secret()?;
    let issuer = decode(&c.issuer)?;
    let mut raw = decode(&c.profile)?;
    let mut p = check_profile(&raw, &issuer)?;
    c.check_routes(&p)?;
    ensure!(
        !c.internet || c.public_h2,
        "internet mode requires public H2"
    );
    ensure!(
        c.public_h2 || (c.profile_source.is_none() && c.public_document.is_none() && c.public_site.is_none()),
        "public H2 settings require public_h2"
    );
    let port = Arc::new(Port::new(c.packet_fd, c.utun)?);
    if c.role == "gateway" {
        if c.public_h2 {
            return crate::public_h2::serve(Arc::new(c), port, raw).await;
        }
        return serve(Arc::new(c), port, raw).await;
    }
    ensure!(c.role == "client", "unknown role");
    if let Some(source) = &c.profile_source {
        crate::profile_source::uri(&source.url)?;
        crate::tls::client_with_root(&source.ca_der, "h2")?;
    }
    if let Some(path) = &c.cache {
        match fs::read(path) {
            Ok(old) => {
                let prev = check_profile(&old, &issuer)?;
                if prev.generation > p.generation {
                    raw = old;
                    p = prev
                } else if prev.generation == p.generation {
                    ensure!(prev == p, "profile version conflict")
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let age = now()?.saturating_sub(p.expires);
    c.check_routes(&p)?;
    if c.multihop {ensure!(age <= 0, "chain profile expired");}
    if c.profile_source.is_none() {
        ensure!(age <= 86400, "recovery window elapsed");
        if age > 300 {
            (raw, p) = timeout(D::from_secs(10), update(&c, &p, &issuer)).await??;
            c.check_routes(&p)?;
        }
    }
    if age <= 300 || c.profile_source.is_none() {
        store(&c, &raw, &p, &issuer)?;
    }
    let mut delay = 1;
    loop {
        if c.multihop {ensure!(now()? < p.expires, "chain profile expired");}
        if c.profile_source.is_none() || now()?.saturating_sub(p.expires) <= 300 {
            try_routes(&c, &port, &p).await?;
        }
        if c.internet && c.profile_source.is_none() && now()?.saturating_sub(p.expires) <= 300 {
            tokio::time::sleep(D::from_secs(delay)).await;
            delay = (delay * 2).min(15);
            continue;
        }
        let source = c
            .profile_source
            .as_ref()
            .context("all signed routes exhausted")?;
        match timeout(
            D::from_secs(10),
            crate::profile_source::newer(&c, source, &p, &issuer),
        )
        .await
        {
            Ok(Ok((next, profile))) => {
                store(&c, &next, &profile, &issuer)?;
                p = profile;
                eprintln!("installed signed profile generation {}", p.generation);
                delay = 1;
                continue;
            }
            Ok(Err(e)) => {
                eprintln!("profile source: {e:#}");
            }
            Err(e) => {
                eprintln!("profile source timeout: {e}");
            }
        }
        tokio::time::sleep(D::from_secs(delay)).await;
        delay = (delay * 2).min(60);
    }
}

async fn try_routes(c: &Config, port: &Port, p: &Profile) -> Result<()> {
    let count=if c.multihop {p.chains.len()} else {p.routes.len()};
    for i in 0..count {
        if c.profile_source.is_some() && now()?.saturating_sub(p.expires) > 300 {
            break;
        }
        #[cfg(target_os="android")] unsafe {crate::android::lipt_android_attempt(i as i32,0)};
        let connect = timeout(D::from_millis(c.timeout_ms), async {
            if c.multihop {
                let ch=&p.chains[i];
                crate::multihop::dial(c,ch,&p.routes[ch.exit]).await
            } else {net::dial(c,&p.routes[i]).await}
        }).await;
        let res = match connect {
            Ok(Ok(l)) if c.internet => {
                #[cfg(not(target_os="android"))]
                let mut rotate =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())?;
                #[cfg(not(target_os="android"))]
                let result = tokio::select! {
                    result = session::client(l, port, c, i) => result,
                    _ = rotate.recv() => Ok(()),
                };
                #[cfg(target_os="android")]
                let result = session::client(l,port,c,i).await;
                #[cfg(target_os="android")] crate::android::state(false);
                println!("{{\"event\":\"reconnecting\"}}");
                result
            }
            Ok(Ok(l)) => session::client(l, port, c, i).await,
            Ok(Err(e)) => Err(e),
            Err(e) => Err(e.into()),
        };
        if let Err(e) = res {
            #[cfg(target_os="android")]
            unsafe {
                let reason=if e.is::<net::IdentityRejected>() {1}
                    else if e.is::<tokio::time::error::Elapsed>() {2}
                    else if e.is::<std::io::Error>() {3} else {4};
                crate::android::lipt_android_attempt(i as i32,reason);
            }
            if e.is::<net::IdentityRejected>() {
                return Err(e);
            }
            eprintln!("route {i} ended: {e:#}")
        };
    }
    Ok(())
}
