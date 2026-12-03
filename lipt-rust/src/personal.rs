// SPDX-License-Identifier: MPL-2.0
//! Route-only imports for an already enrolled personal desktop client.
use crate::config::{Config, Profile, check_profile, decode, now};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{fs, io::{Read, Write}, os::unix::fs::{DirBuilderExt, OpenOptionsExt}, path::{Path, PathBuf}};

pub fn location() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("home directory unavailable")?;
    Ok(PathBuf::from(home).join("Library/Application Support/LIPT/routes.liptprofile"))
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>> {
    let file = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    ensure!(file.metadata()?.is_file(), "expected a regular profile file");
    let mut raw = Vec::new();
    file.take(32769).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 32768, "profile exceeds 32 KiB");
    Ok(raw)
}

pub(crate) fn validate(raw: &[u8], cfg: &Config, base: &Profile) -> Result<Profile> {
    let p = check_profile(raw, &decode(&cfg.issuer)?)?;
    // The wire parser permits forward-compatible extensions. Desktop exports
    // must contain only the fields defined for a public route update.
    let env:serde_json::Value=serde_json::from_slice(raw)?;
    let body:serde_json::Value=serde_json::from_str(env["body"].as_str().context("missing body")?)?;
    let exact=|v:&serde_json::Value,n| v.as_object().is_some_and(|m| m.len()==n);
    ensure!(exact(&env,2) && exact(&body,if p.version==3 {6} else {4}) &&
            body["routes"].as_array().is_some_and(|r| r.iter().all(|row|exact(row,5))),
            "unexpected personal profile fields");
    cfg.check_routes(&p)?;
    ensure!(cfg.internet && cfg.public_h2 && cfg.role == "client", "personal client required");
    ensure!(p.generation >= base.generation, "older profile generation");
    ensure!(p.generation != base.generation || &p == base, "profile version conflict");
    for r in &p.routes {
        ensure!(matches!(r.ip, std::net::IpAddr::V4(ip) if crate::wire::public_v4(ip.octets())) &&
            base.routes.iter().any(|old| old.name == r.name),
            "endpoint outside enrolled network configuration");
    }
    for chain in &p.chains {
        ensure!(matches!(chain.entry.ip(),std::net::IpAddr::V4(ip) if crate::wire::public_v4(ip.octets()))
            && chain.entry.ip()!=p.routes[chain.exit].ip,"personal chain needs distinct public gateway IPs");
    }
    Ok(p)
}

pub fn current(cfg: &Config, path: &Path) -> Result<(Vec<u8>, Profile)> {
    let initial = decode(&cfg.profile)?;
    let base = check_profile(&initial, &decode(&cfg.issuer)?)?;
    let raw = match read(path) {
        Ok(data) => data,
        Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind()==std::io::ErrorKind::NotFound) => initial,
        Err(e) => return Err(e),
    };
    let p = validate(&raw, cfg, &base)?;
    Ok((raw, p))
}

pub fn select(cfg: &mut Config, path: &Path) -> Result<Profile> {
    let (raw, profile) = current(cfg,path)?;
    cfg.profile = STANDARD.encode(raw);
    Ok(profile)
}

pub fn manage(cfg: &mut Config, args: &[std::ffi::OsString], path: &Path) -> Result<()> {
    let (active, old) = current(cfg,path)?;
    if matches!(args, [op] if op == "export") {
        ensure!(old.expires > now()?, "profile expired");
        std::io::stdout().write_all(&active)?;
        return Ok(());
    }
    let p = match args {
        [op] if op == "show" => old,
        [op,file] if op == "import" => {
            let raw = read(Path::new(file))?;
            let base = check_profile(&decode(&cfg.profile)?, &decode(&cfg.issuer)?)?;
            let new = validate(&raw,cfg,&base)?;
            ensure!(new.expires > now()?, "profile expired");
            ensure!(new.generation > old.generation || new == old, "rollback or version conflict");
            let parent = path.parent().context("profile directory")?;
            fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
            cfg.cache = Some(path.to_owned());
            crate::app::store(cfg, &raw, &new, &decode(&cfg.issuer)?)?;
            new
        }
        _ => bail!("expected profile show or profile import FILE"),
    };
    summary(&p)
}

pub(crate) fn summary(p:&Profile)->Result<()> {
    println!("{}", serde_json::json!({"generation":p.generation,"expires":p.expires,"format":p.version,"client_abi":crate::config::CLIENT_ABI,
        "chains":p.chains.iter().map(|ch|format!("{} → {}",ch.entry,p.routes[ch.exit].addr())).collect::<Vec<_>>(),
        "routes":p.routes.iter().map(|r| r.addr().to_string()).collect::<Vec<_>>() }));
    Ok(())
}
