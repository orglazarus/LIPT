// SPDX-License-Identifier: MPL-2.0
//! Boundary for the Android VPN service. Only an authenticated H2 client can be started.
use crate::config::{Config, Profile, check_profile, decode, now};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{fs::File, os::fd::BorrowedFd, time::Duration};

unsafe extern "C" {
    pub(crate) fn lipt_android_protect(fd: i32) -> i32;
    pub(crate) fn lipt_android_sample(up: i64, down: i64);
    pub(crate) fn lipt_android_attempt(route: i32, reason: i32);
    fn lipt_android_state(ready: i32);
}
pub(crate) fn state(ready: bool) { unsafe { lipt_android_state(ready.into()) } }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    version: u8,
    cert: String,
    issuer: String,
    token: String,
    profile: String,
}

fn parse(data: &[u8], fd: i32) -> Result<(Config, Profile)> {
    let e: Enrollment = serde_json::from_slice(data)?;
    ensure!(e.version == 1, "unsupported mobile enrollment");
    let cfg = Config {
        role: "client".into(), packet_fd: fd, utun: false, listen: None, key: None,
        cert: e.cert, token: e.token, issuer: e.issuer, profile: e.profile,
        cache: None, public_h2: true, multihop: false, relay_exit: None, relay_master: None,
        internet: true, public_site: None, public_document: None, profile_source: None,
        timeout_ms: 10000, heartbeat_ms: 5000, idle_probe_max_ms: None, packet_policy: None,
    };
    cfg.secret()?;
    crate::tls::client(&cfg, "h2")?;
    let profile = check_profile(&decode(&cfg.profile)?, &decode(&cfg.issuer)?)?;
    cfg.check_routes(&profile)?;
    Ok((cfg, profile))
}

// JNI copies or pins bounded Java arrays for the duration of these calls.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8]> {
    ensure!(!ptr.is_null() && (1..=131072).contains(&len), "invalid enrollment length");
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn lipt_mobile_check(p:*const u8,n:usize,old:*const u8,m:usize)->i32 {
    let result=(||->Result<()> {
        let (cfg, profile)=parse(unsafe {bytes(p,n)?},3)?;
        ensure!(profile.expires > now()?, "expired");
        if m!=0 {
            let (prior,floor)=parse(unsafe {bytes(old,m)?},3)?;
            ensure!(cfg.issuer==prior.issuer && cfg.cert==prior.cert && cfg.token==prior.token
                    && (profile.generation>floor.generation || profile==floor),
                    "issuer change or profile rollback");
        }
        Ok(())
    })();
    i32::from(result.is_ok())
}
#[unsafe(no_mangle)]
unsafe extern "C" fn lipt_mobile_run(p:*const u8,n:usize,tun:i32,stop:i32)->i32 {
    let result=(|| -> Result<()> {
        let (cfg, profile)=parse(unsafe {bytes(p,n)?},tun)?;
        ensure!(profile.expires > now()? && stop>=0 && tun>=0, "inactive enrollment or invalid fd");
        let life=File::from(unsafe{BorrowedFd::borrow_raw(stop)}.try_clone_to_owned()?);
        tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
            // The service owns the read end and never registers it elsewhere.
            let end=unsafe {tokio::io::unix::AsyncFd::register(life)}?;
            let ttl=Duration::from_secs(u64::try_from(profile.expires-now()?)?);
            tokio::select! {
                result=crate::run(cfg)=>result,
                signal=end.readable()=>{let _event=signal?; Ok(())},
                _=tokio::time::sleep(ttl)=>anyhow::bail!("profile expired"),
            }
        })
    })();
    i32::from(result.is_ok())
}
