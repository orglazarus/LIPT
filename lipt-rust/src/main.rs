// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
#[cfg(target_os="macos")] use anyhow::Context;
use std::io::Read;
use zeroize::Zeroizing;
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(target_os="macos")]
    if let [op,rest @ ..]=args.as_slice() && op=="relay-access" {return lipt::relay_key::provision(rest);}
    if let [op,rest @ ..]=args.as_slice() && op=="policy" {return lipt::policy::manage(rest);}
    #[cfg(target_os="macos")]
    if let [op,nic,hash]=args.as_slice() && op=="split-worker" {
        return lipt::split_proxy::run(nic.to_str().context("interface")?, hash.to_str().context("policy digest")?).await;
    }
    if args.len()==1 && args[0]=="multi-gateway" {
        // exec resets dumpability. Drop it in the final process before receiving device keys.
        #[cfg(target_os = "linux")]
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut bytes=Zeroizing::new(Vec::new());
        std::io::stdin().take(262145).read_to_end(&mut bytes)?;
        ensure!(bytes.len()<=262144,"multi-device startup too large");
        return lipt::run_multi(&bytes).await;
    }
    let managed=args.first().is_some_and(|s|s=="managed");
    let mut cfg: lipt::config::Config = if managed {
        args.remove(0);
        #[cfg(not(target_os="macos"))]
        anyhow::bail!("managed enrollment requires macOS");
        #[cfg(target_os="macos")]
        {
            let cfg=lipt::enrollment::credentials()?;
            if let [op,rest @ ..]=args.as_slice() && op=="profile" {
                return lipt::enrollment::manage(&cfg,rest);
            }
            ensure!(matches!(args.as_slice(),[op] if op=="--personal" || op=="--personal-multihop"),"invalid managed operation");
            cfg
        }
    } else {
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::stdin().take(262145).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 262144, "startup descriptor too large");
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid startup descriptor"))?
    };
    match args.as_slice() {
        [] => {}
        [op, rest @ ..] if (op == "--personal" || op == "--personal-multihop") && rest.len() <= 1 => {
            cfg.multihop=op=="--personal-multihop";
            let location = match rest {
                [path] => std::path::PathBuf::from(path),
                _ => lipt::personal::location()?,
            };
            let profile = if managed {
                #[cfg(not(target_os="macos"))]
                anyhow::bail!("unsupported managed client");
                #[cfg(target_os="macos")]
                {
                    use base64::{Engine,engine::general_purpose::STANDARD};
                    let (raw,p)=lipt::enrollment::current(&cfg)?;
                    cfg.profile=STANDARD.encode(raw);cfg.cache=None;cfg.packet_policy=match lipt::policy::snapshot(){
                        Ok((policy, hash)) => { if policy.flow_enabled(){ println!("split {hash}"); } Some(policy) }
                        Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|x|x.kind()==std::io::ErrorKind::NotFound)=>None,
                        Err(e)=>return Err(e)
                    };
                    ensure!(cfg.profile_source.is_none() && p.expires>lipt::config::now()?,"managed profile expired or incompatible");
                    p
                }
            }else{lipt::personal::select(&mut cfg,&location)?};
            if cfg.multihop {lipt::relay_key::load_personal(&mut cfg)?;}
            let mut addresses: Vec<_> = if cfg.multihop {
                profile.chains.iter().map(|ch|ch.entry.ip().to_string()).collect()
            } else {profile.routes.iter().map(|r|r.ip.to_string()).collect()};
            addresses.sort();
            addresses.dedup();
            println!("uplinks {}", addresses.join(" "));
            if std::env::var_os("LIPT_GUARD_PORT_BASE").is_some(){
                use std::io::Write;
                use std::os::fd::FromRawFd;
                let peers:Vec<_>=if cfg.multihop {profile.chains.iter().map(|c|c.entry.to_string()).collect()}
                    else {profile.routes.iter().map(|r|r.addr().to_string()).collect()};
                println!("guard {}",peers.join(" "));
                std::io::stdout().flush()?;
                let mut ack=[0u8];
                unsafe{std::fs::File::from_raw_fd(4)}.read_exact(&mut ack)?;
                ensure!(ack==*b"Y","system guard was not armed");
                ensure!(cfg.profile_source.is_none(),"guard requires offline route selection");
            }
        }
        [op, rest @ ..] if op == "profile" =>
            return lipt::personal::manage(&mut cfg,rest,&lipt::personal::location()?),
        _ => anyhow::bail!("unknown client command"),
    }
    lipt::run(cfg).await
}
