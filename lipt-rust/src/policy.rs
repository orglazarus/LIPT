// SPDX-License-Identifier: MPL-2.0
//! Shared flow policy. Application and domain evidence must come from the platform adapter.
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::{HashSet, BTreeSet},
    ffi::OsString,
    fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Direct,
    Vpn,
    Block,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(skip)]
    prefixes: BTreeSet<(IpAddr,u8)>,
    #[serde(skip)]
    names: HashSet<String>,
    id: String,
    priority: u32,
    action: Action,
    #[serde(default)]
    apps: Option<Vec<String>>,
    #[serde(default)]
    domains: Option<Vec<String>>,
    #[serde(default)]
    subnets: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u32,
    default: Action,
    rules: Vec<Rule>,
}
fn cidr(value: &str) -> Result<(IpAddr, u8)> {
    let (a, b) = value.split_once('/').context("CIDR prefix required")?;
    let ip: IpAddr = a.parse()?;
    let n: u8 = b.parse()?;
    ensure!(
        n <= if ip.is_ipv4() { 32 } else { 128 },
        "invalid prefix length"
    );
    Ok((ip, n))
}
impl Rule {
    fn matches_ip(&self, ip: IpAddr) -> bool {
        (0..=if ip.is_ipv4() {32} else {128}).any(|n| self.prefixes.contains(&(network(ip,n),n)))
    }
}
pub(crate) fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
pub const MAX_POLICY: usize = 8 * 1024 * 1024;
fn network(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => std::net::Ipv4Addr::from(u32::from(a) & u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)).into(),
        IpAddr::V6(a) => std::net::Ipv6Addr::from(u128::from(a) & u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)).into()
    }
}
impl Policy {
    pub fn flow_enabled(&self) -> bool { self.version == 2 }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() <= MAX_POLICY, "policy exceeds 8 MiB");
        let mut p: Self = serde_json::from_slice(raw)?;
        ensure!(
            matches!(p.version, 1 | 2) && p.rules.len() <= 256,
            "unsupported policy version or rule count"
        );
        let mut ids = HashSet::new();
        let mut ranks = HashSet::new();
        for r in &mut p.rules {
            ensure!(
                !r.id.is_empty() && ids.insert(&r.id) && ranks.insert(r.priority),
                "duplicate or empty rule identity"
            );
            for list in [&r.apps, &r.domains, &r.subnets].into_iter().flatten() {
                ensure!(
                    !list.is_empty() && list.iter().all(|s| !s.is_empty()),
                    "empty selector"
                );
            }
            for d in r.domains.iter().flatten() {
                ensure!(
                    valid_domain(d.strip_prefix("*.").unwrap_or(d)),
                    "invalid DNS name"
                );
            }
            r.names = r.domains.iter().flatten().map(|d| d.to_ascii_lowercase()).collect();
            for c in r.subnets.iter().flatten() {
                let (ip, len) = cidr(c)?;
                ensure!(p.version == 1 || network(ip, len) == ip, "CIDR contains host bits");
                r.prefixes.insert((network(ip, len), len));
            }
        }
        p.rules.sort_by_key(|r| r.priority);
        Ok(p)
    }
    pub(crate) fn decide(&self, app: Option<&str>, domain: Option<&str>, ip: IpAddr) -> Action {
        let mut unknown = None;
        for r in &self.rules {
            if r.subnets.is_some() && !r.matches_ip(ip) {
                continue;
            }
            if let (Some(list), Some(id)) = (&r.apps, app)
                && !list.iter().any(|s| s == id)
            {
                continue;
            }
            if let (Some(_), Some(name)) = (&r.domains, domain) {
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                let mut zone = name.as_str();
                let mut matched = r.names.contains(&name);
                loop {
                    matched |= r.names.contains(&format!("*.{zone}"));
                    if matched { break; }
                    match zone.split_once('.') { Some((_, rest)) => zone = rest, None => break }
                }
                if !matched { continue; }
            }
            if (r.apps.is_some() && app.is_none()) || (r.domains.is_some() && domain.is_none()) {
                unknown = Some(unknown.unwrap_or(Action::Direct).max(r.action));
            } else {
                return unknown.unwrap_or(r.action).max(r.action);
            }
        }
        unknown.unwrap_or(self.default).max(self.default)
    }
    fn network_policy(&self) -> Result<()> {
        if self.flow_enabled() {
            ensure!(self.default == Action::Vpn, "split policy must default to VPN");
            return Ok(());
        }
        ensure!(
            self.default != Action::Direct
                && self
                    .rules
                    .iter()
                    .all(|r| r.action != Action::Direct && r.apps.is_none() && r.domains.is_none()),
            "current packet adapter supports subnet VPN/block only; use explain for flow rules"
        );
        Ok(())
    }
    pub fn blocks(&self, packet: &[u8]) -> bool {
        let dest = match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 => {
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap())
            }
            Some(6) if packet.len() >= 40 => {
                IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap())
            }
            _ => return true,
        };
        // The v2 flow selectors are explicitly scoped to proxy TCP CONNECT.
        // Re-applying them without metadata would block the DoH and VPN sockets
        // of the proxy itself. Unproxied packets have only subnet rules.
        if self.flow_enabled() {
            return self.rules.iter()
                .filter(|rule| rule.apps.is_none() && rule.domains.is_none())
                .find(|rule| rule.subnets.is_none() || rule.matches_ip(dest))
                .map_or(self.default, |rule| rule.action) == Action::Block;
        }
        self.decide(None, None, dest) == Action::Block
    }
}
fn location() -> Result<PathBuf> {
    Ok(crate::personal::location()?.with_file_name("traffic-policy.json"))
}
fn read(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "policy must be a regular file");
    let mut raw = Vec::new();
    file.take(MAX_POLICY as u64 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() <= MAX_POLICY, "oversized policy");
    Ok(raw)
}
pub fn fingerprint(raw: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256,raw).as_ref().iter().map(|b|format!("{b:02x}")).collect()
}
pub fn snapshot() -> Result<(Policy, String)> {
    let raw = read(&location()?)?;
    let policy = Policy::parse(&raw)?;
    policy.network_policy()?;
    Ok((policy, fingerprint(&raw)))
}
pub fn active() -> Result<Option<Policy>> {
    match read(&location()?) {
        Ok(bytes) => {
            let p = Policy::parse(&bytes)?;
            p.network_policy()?;
            Ok(Some(p))
        }
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|x| x.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}
pub fn manage(args: &[OsString]) -> Result<()> {
    match args {
        [op, file, app, domain, addr] if op == "explain" => {
            let p = Policy::parse(&read(Path::new(file))?)?;
            let a = app.to_str().context("invalid app")?;
            let d = domain.to_str().context("invalid domain")?;
            ensure!(
                d == "-" || valid_domain(d.trim_end_matches('.')),
                "invalid domain"
            );
            println!(
                "{:?}",
                p.decide(
                    (a != "-").then_some(a),
                    (d != "-").then_some(d),
                    addr.to_str().context("IP required")?.parse()?
                )
            );
        }
        [op] if op == "show" => {
            let path=location()?;
            let (raw,rev)=match read(&path){
                Ok(raw)=>{Policy::parse(&raw)?;let h=fingerprint(&raw);(raw,h)}
                Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|x|x.kind()==std::io::ErrorKind::NotFound)=>
                    (br#"{"version":1,"default":"vpn","rules":[]}"#.to_vec(),"absent".to_owned()),
                Err(e)=>return Err(e)
            };
            println!("{}",serde_json::json!({"revision":rev,"policy":serde_json::from_slice::<serde_json::Value>(&raw)?}));
        }
        [op, file] if op == "check" => { Policy::parse(&read(Path::new(file))?)?.network_policy()?; }
        [op, file, ..] if (op=="import" && args.len()==2) || (op=="replace" && args.len()==3) => {
            let raw = read(Path::new(file))?;
            Policy::parse(&raw)?.network_policy()?;
            let path = location()?;
            let dir = path.parent().context("policy directory")?;
            fs::create_dir_all(dir)?;
            use std::os::{fd::AsRawFd,unix::fs::OpenOptionsExt};
            let lock=fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600)
                .custom_flags(libc::O_NOFOLLOW).open(dir.join("traffic-policy.lock"))?;
            ensure!(unsafe{libc::flock(lock.as_raw_fd(),libc::LOCK_EX)}==0,"policy lock");
            if let Some(expected)=args.get(2) {
                let current=match read(&path) {
                    Ok(raw)=>fingerprint(&raw),
                    Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|x|x.kind()==std::io::ErrorKind::NotFound)=>"absent".into(),
                    Err(e)=>return Err(e)
                };
                ensure!(expected.to_str()==Some(&current),"policy changed concurrently");
            }
            let mut staged = tempfile::NamedTempFile::new_in(dir)?;
            staged.write_all(&raw)?;
            staged.as_file().sync_all()?;
            staged.persist(path)?;
            println!("Policy applies on the next connection");
        }
        _ => bail!("usage: policy explain FILE APP|- DOMAIN|- IP | policy import FILE"),
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_app_domain_and_shared_subnet() {
        let p=Policy::parse(br#"{"version":1,"default":"vpn","rules":[{"id":"news","priority":1,"apps":["browser"],"domains":["*.example.org"],"action":"vpn"},{"id":"browser","priority":2,"apps":["browser"],"action":"direct"}]}"#).unwrap();
        let ip = "1.1.1.1".parse().unwrap();
        assert_eq!(
            p.decide(Some("browser"), Some("news.example.org"), ip),
            Action::Vpn
        );
        assert_eq!(
            p.decide(Some("browser"), Some("notexample.org"), ip),
            Action::Direct
        );
        assert_eq!(p.decide(Some("browser"), None, ip), Action::Vpn);
        assert_eq!(p.decide(None, Some("elsewhere.test"), ip), Action::Vpn);
        assert!(p.network_policy().is_err());
    }
    #[test]
    fn split_flow_and_packet_have_distinct_evidence() {
        let p=Policy::parse(br#"{"version":2,"default":"vpn","rules":[
            {"id":"app","priority":1,"apps":["browser"],"domains":["*.example.org"],"subnets":["203.0.113.0/24"],"action":"direct"},
            {"id":"secret","priority":2,"domains":["secret.test"],"action":"block"},
            {"id":"v6","priority":3,"subnets":["2001:db8::/32"],"action":"block"}]}"#).unwrap();
        p.network_policy().unwrap();
        let ip="203.0.113.1".parse().unwrap();
        assert_eq!(p.decide(Some("browser"),Some("news.example.org"),ip),Action::Direct);
        assert_eq!(p.decide(None,Some("news.example.org"),ip),Action::Vpn);
        assert_eq!(p.decide(Some("browser"),Some("badexample.org"),ip),Action::Vpn);
        assert_eq!(p.decide(Some("browser"),Some("news.example.org"),"203.0.114.1".parse().unwrap()),Action::Vpn);
        assert_eq!(p.decide(Some("browser"),Some("secret.test"),ip),Action::Block);
        let mut pkt=[0u8;40];pkt[0]=0x60;pkt[24..28].copy_from_slice(&[0x20,1,0x0d,0xb8]);
        assert!(p.blocks(&pkt));pkt[27]=0xb9;assert!(!p.blocks(&pkt));
    }
    #[test]
    fn ipv6_packet_filter() {
        let p=Policy::parse(br#"{"version":1,"default":"vpn","rules":[{"id":"v6","priority":1,"subnets":["2001:db8::/32"],"action":"block"}]}"#).unwrap();
        let mut pkt = [0u8; 40];
        pkt[0] = 0x60;
        pkt[24..28].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        assert!(p.blocks(&pkt));
        pkt[27] = 1;
        assert!(!p.blocks(&pkt));
    }
}
