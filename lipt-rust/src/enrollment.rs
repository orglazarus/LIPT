// SPDX-License-Identifier: MPL-2.0
//! macOS production entry points; the CLI returns only signed public metadata.
use crate::{
    config::{Config, Profile, check_profile, decode, now},
    personal,
};
use anyhow::{Result, bail, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use std::{
    ffi::{CString, OsString},
    io::Write,
    path::Path,
};
use zeroize::Zeroizing;
unsafe extern "C" {
    fn lipt_enrollment(data: *mut u8, size: *mut usize) -> i32;
    fn lipt_route_record(
        service: *const i8,
        generation: *const i8,
        data: *mut u8,
        size: *mut usize,
    ) -> i32;
}
pub fn credentials() -> Result<Config> {
    let mut raw = Zeroizing::new(vec![0u8; 262144]);
    let mut size = raw.len();
    let rc = unsafe { lipt_enrollment(raw.as_mut_ptr(), &mut size) };
    ensure!(rc == 0, "client Keychain OSStatus {rc}");
    serde_json::from_slice(&raw[..size]).map_err(|_| anyhow::anyhow!("invalid client enrollment"))
}
fn service(cfg: &Config) -> Result<CString> {
    let hash = digest(&SHA256, &decode(&cfg.issuer)?);
    let id: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Ok(CString::new(format!("LIPT.personal.routes.v1.{id}"))?)
}
fn latest(cfg: &Config) -> Result<Option<(Vec<u8>, Profile)>> {
    let key = service(cfg)?;
    let mut bytes = vec![0; 32768];
    let mut len = bytes.len();
    let rc =
        unsafe { lipt_route_record(key.as_ptr(), std::ptr::null(), bytes.as_mut_ptr(), &mut len) };
    if rc == -25300 {
        return Ok(None);
    }
    ensure!(rc == 0, "profile Keychain OSStatus {rc}");
    bytes.truncate(len);
    let base = check_profile(&decode(&cfg.profile)?, &decode(&cfg.issuer)?)?;
    let profile = personal::validate(&bytes, cfg, &base)?;
    Ok(Some((bytes, profile)))
}
pub fn current(cfg: &Config) -> Result<(Vec<u8>, Profile)> {
    latest(cfg)?
        .ok_or_else(|| anyhow::anyhow!("trusted route state missing; operator enrollment required"))
}
pub fn manage(cfg: &Config, args: &[OsString]) -> Result<()> {
    let p = match args {
        [op] if op == "show" => current(cfg)?.1,
        [op] if op == "export" => {
            let (raw, p) = current(cfg)?;
            ensure!(p.expires > now()?, "profile expired");
            std::io::stdout().write_all(&raw)?;
            return Ok(());
        }
        [op, file] if op == "import" || op == "seed" => {
            let previous = latest(cfg)?;
            let floor = match previous {
                Some((_, p)) => p,
                None if op == "seed" => personal::current(cfg, &personal::location()?)?.1,
                None => bail!("trusted route state missing; operator enrollment required"),
            };
            let mut raw = personal::read(Path::new(file))?;
            let base = check_profile(&decode(&cfg.profile)?, &decode(&cfg.issuer)?)?;
            let new = personal::validate(&raw, cfg, &base)?;
            ensure!(new.expires > now()?, "profile expired");
            ensure!(
                new.generation > floor.generation || new == floor,
                "rollback or version conflict"
            );
            let key = service(cfg)?;
            let generation_key = CString::new(format!("{:020}", new.generation))?;
            let mut n = raw.len();
            let rc = unsafe {
                lipt_route_record(
                    key.as_ptr(),
                    generation_key.as_ptr(),
                    raw.as_mut_ptr(),
                    &mut n,
                )
            };
            ensure!(rc == 0 || rc == -25299, "profile Keychain OSStatus {rc}");
            let stored = current(cfg)?.1;
            ensure!(
                stored == new,
                "version conflict or generation advanced concurrently"
            );
            stored
        }
        _ => bail!("invalid managed profile operation"),
    };
    personal::summary(&p)
}
