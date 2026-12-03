// SPDX-License-Identifier: MPL-2.0
// Look up only through LIPT's local DoH worker. Never use the system search list.
use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::{io::{AsyncReadExt,AsyncWriteExt}, net::TcpStream};

fn name(buf: &[u8], at: &mut usize) -> Result<String> {
    let mut pos = *at;
    let mut jumped = false;
    let mut labels = Vec::new();
    let mut total = 0;
    for _ in 0..128 {
        let n = *buf.get(pos).context("truncated name")? as usize;
        pos += 1;
        if n & 0xc0 == 0xc0 {
            let low = *buf.get(pos).context("short pointer")? as usize;
            if !jumped { *at = pos+1; jumped = true; }
            let target = ((n & 63) << 8) | low;
            ensure!(target < pos-1,"invalid DNS pointer");
            pos = target;
        } else {
            ensure!(n <= 63,"bad label");
            if n == 0 {
                if !jumped { *at = pos; }
                return Ok(labels.join("."));
            }
            let label = std::str::from_utf8(buf.get(pos..pos+n).context("short label")?)?;
            ensure!(!label.contains('.') && label.is_ascii(),"bad DNS label");
            total += n+1;
            ensure!(total <= 254,"long DNS name");
            labels.push(label.to_ascii_lowercase());
            pos += n;
        }
    }
    anyhow::bail!("DNS pointer depth")
}
fn word(buf: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(buf.get(at..at+2).context("short DNS field")?.try_into()?))
}
fn answers(buf: &[u8], id: u16, host: &str, ty: u16) -> Result<Vec<IpAddr>> {
    ensure!(word(buf,0)?==id && word(buf,2)? & 0xfa0f == 0x8000 && word(buf,4)?==1,"DNS response rejected");
    let mut at = 12;
    ensure!(name(buf,&mut at)? == host && word(buf,at)?==ty && word(buf,at+2)?==1,"DNS question mismatch");
    at+=4;
    let mut addresses = Vec::new();
    let mut aliases = std::collections::HashMap::new();
    for _ in 0..word(buf,6)? {
        let owner = name(buf,&mut at)?;
        let kind=word(buf,at)?;
        let class=word(buf,at+2)?;
        let size=usize::from(word(buf,at+8)?);
        at+=10;
        let data=buf.get(at..at+size).context("short answer")?;
        if class==1 {
            match (kind,size) {
                (1,4) if ty==1 => addresses.push((owner,IpAddr::V4(Ipv4Addr::from(<[u8;4]>::try_from(data)?)))),
                (28,16) if ty==28 => addresses.push((owner,IpAddr::V6(Ipv6Addr::from(<[u8;16]>::try_from(data)?)))),
                (5,_) => { let mut cursor=at; let target=name(buf,&mut cursor)?; ensure!(cursor==at+size,"bad CNAME"); aliases.insert(owner,target); }
                _ => {}
            }
        }
        at+=size;
    }
    let mut owner=host;
    for _ in 0..16 {
        match aliases.get(owner) {
            Some(target) => owner=target,
            None => return Ok(addresses.into_iter().filter_map(|(n,ip)|(n==owner).then_some(ip)).take(16).collect())
        }
    }
    anyhow::bail!("CNAME chain too long")
}
async fn query(host:&str, ty:u16)->Result<Vec<IpAddr>> {
    let mut id=[0;2];
    aws_lc_rs::rand::fill(&mut id).map_err(|_|anyhow::anyhow!("DNS transaction identity"))?;
    let mut q=id.to_vec();
    q.extend_from_slice(&[1,0,0,1,0,0,0,0,0,0]);
    for label in host.split('.') {q.push(label.len() as u8);q.extend_from_slice(label.as_bytes());}
    q.push(0); q.extend_from_slice(&ty.to_be_bytes());q.extend_from_slice(&[0,1]);
    let mut conn=TcpStream::connect((Ipv4Addr::LOCALHOST,53)).await?;
    conn.write_u16(q.len() as u16).await?;conn.write_all(&q).await?;
    let mut answer=vec![0;conn.read_u16().await? as usize];conn.read_exact(&mut answer).await?;
    answers(&answer,u16::from_be_bytes(id),host,ty)
}
pub async fn lookup(host:&str)->Result<Vec<IpAddr>> {
    let (a,b)=tokio::join!(query(host,1),query(host,28));
    let mut ips=a?; ips.extend(b?);
    ensure!(!ips.is_empty(),"no destination addresses");
    Ok(ips)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn accept_only_question_and_reachable_answer(){
        let mut b=vec![0,7,0x81,0x80,0,1,0,2,0,0,0,0,1,b'x',0,0,1,0,1];
        b.extend_from_slice(&[0xc0,12,0,1,0,1,0,0,0,1,0,4,1,2,3,4]);
        b.extend_from_slice(&[1,b'y',0,0,1,0,1,0,0,0,1,0,4,9,9,9,9]);
        assert_eq!(answers(&b,7,"x",1).unwrap(),vec![IpAddr::V4(Ipv4Addr::new(1,2,3,4))]);
        assert!(answers(&b,7,"y",1).is_err());
        assert!(answers(&b,8,"x",1).is_err());
        assert!(answers(&b[..b.len()-1],7,"x",1).is_err());
    }
}
