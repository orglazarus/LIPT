// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, bail, ensure};
use aws_lc_rs::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use bytes::{BufMut, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const OPEN: u8 = 1;
pub const ACCEPT: u8 = 2;
pub const IP: u8 = 3;
pub const PING: u8 = 4;
pub const PONG: u8 = 5;
pub const REFRESH: u8 = 7;
pub const PROFILE: u8 = 8;
pub const ACK: u8 = 9;
pub const SETTINGS: [u8; 42] = [
    5, 0, 192, 0, 2, 1, 192, 0, 2, 2, 253, 58, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 253, 58,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
];

#[derive(Clone)]
pub struct Frame(pub u8, pub Bytes);
pub fn length(h: &[u8]) -> Result<(u8, usize)> {
    ensure!(h.len() == 4 && h[0] == 2, "invalid LIPT header");
    let n = u16::from_be_bytes([h[2], h[3]]) as usize;
    let range = match h[1] {
        OPEN | REFRESH => 48..=112,
        ACCEPT => 90..=154,
        IP => 20..=1280,
        PING | PONG => 8..=1280,
        PROFILE => 1..=32768,
        ACK => 0..=0,
        _ => bail!("unknown frame type"),
    };
    ensure!(range.contains(&n), "invalid frame size");
    Ok((h[1], n))
}
impl Frame {
    pub(crate) fn encode_into(&self, out: &mut impl BufMut) {
        out.put_slice(&[2, self.0]);
        out.put_u16(self.1.len() as u16);
        out.put_slice(&self.1);
    }

    pub fn wire(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + self.1.len());
        self.encode_into(&mut buf);
        buf
    }
    pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let mut head = [0; 4];
        r.read_exact(&mut head).await?;
        let (k, n) = length(&head)?;
        let mut body = vec![0; n];
        r.read_exact(&mut body).await?;
        Ok(Self(k, body.into()))
    }
    pub fn datagram(raw: Bytes) -> Result<Self> {
        ensure!(raw.len() >= 4, "short datagram");
        let (kind, n) = length(&raw[..4])?;
        ensure!(
            matches!(kind, IP | PING | PONG) && n <= 1024 && n + 4 == raw.len(),
            "invalid datagram"
        );
        Ok(Self(kind, raw.slice(4..)))
    }
}
pub fn random(n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0; n];
    SystemRandom::new()
        .fill(&mut v)
        .map_err(|_| anyhow::anyhow!("OS RNG failed"))?;
    Ok(v)
}
pub fn choose(n: u8) -> Result<usize> {
    let limit = 256 - 256 % (n as usize);
    loop {
        let v = random(1)?[0] as usize;
        if v < limit {
            return Ok(v % n as usize);
        }
    }
}
fn message(role: u8, b: &[u8; 32], s: &[u8], pad: &[u8]) -> Vec<u8> {
    [b"LIPT/2\0".as_slice(), &[role], b, s, pad].concat()
}
pub fn proof(k: &[u8], role: u8, b: &[u8; 32]) -> Result<Bytes> {
    let pad = random(choose(65)?)?;
    let s = if role == b'S' {
        SETTINGS.as_slice()
    } else {
        &[]
    };
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA384, k),
        &message(role, b, s, &pad),
    );
    Ok([s, tag.as_ref(), &pad].concat().into())
}
pub fn verify(k: &[u8], role: u8, b: &[u8; 32], data: &[u8]) -> bool {
    let s = if role == b'S' {
        SETTINGS.as_slice()
    } else {
        &[]
    };
    let off = s.len() + 48;
    if !(off..=off + 64).contains(&data.len()) || !data.starts_with(s) {
        return false;
    }
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA384, k),
        &message(role, b, s, &data[off..]),
        &data[s.len()..off],
    )
    .is_ok()
}
pub fn check_ip(p: &[u8], up: bool) -> Result<()> {
    ensure!(packet_allowed(p, up, false)?, "IP route");
    Ok(())
}

/// Only the assigned client may send. Host/link multicast and local routes never enter the internet gateway.
pub fn packet_allowed(p: &[u8], up: bool, internet: bool) -> Result<bool> {
    ensure!((20..=1280).contains(&p.len()), "IP length");
    let (src, dst, a, b) = match p[0] >> 4 {
        4 => {
            let h = (p[0] & 15) as usize * 4;
            ensure!(
                (20..=p.len()).contains(&h) && u16::from_be_bytes([p[2], p[3]]) as usize == p.len(),
                "IPv4 header"
            );
            let mut sum: u32 = p[..h]
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
                .sum();
            while sum > 65535 {
                sum = (sum & 65535) + (sum >> 16)
            }
            ensure!(sum == 65535, "IPv4 checksum");
            (&p[12..16], &p[16..20], &SETTINGS[2..6], &SETTINGS[6..10])
        }
        6 => {
            ensure!(
                p.len() >= 40 && 40 + u16::from_be_bytes([p[4], p[5]]) as usize == p.len(),
                "IPv6 header"
            );
            (&p[8..24], &p[24..40], &SETTINGS[10..26], &SETTINGS[26..42])
        }
        _ => bail!("IP version"),
    };
    let (client, remote) = if up { (src, dst) } else { (dst, src) };
    if !internet {
        return Ok(client == a && remote == b);
    }
    if client != a {
        return Ok(false);
    }
    Ok(match remote {
        [a, b, c, d] => p[0] == 0x45 && public_v4([*a,*b,*c,*d]),
        ip => {
            (ip[0] & 0xe0) == 0x20
                && !ip.starts_with(&[0x20, 0x01, 0x0d, 0xb8])
                && !ip.starts_with(&[0x20, 0x02])
                && !ip.starts_with(&[0x20, 1, 0, 0])
                && matches!(p[6], 6 | 17 | 58)
        }
    })
}

pub fn public_v4([a,b,c,_]: [u8;4]) -> bool {
    !matches!(
                    (a, b, c),
                    (0 | 10 | 127, _, _)
                        | (100, 64..=127, _)
                        | (169, 254, _)
                        | (172, 16..=31, _)
                        | (192, 0, 0 | 2)
                        | (192, 88, 99)
                        | (192, 168, _)
                        | (198, 18 | 19, _)
                        | (198, 51, 100)
                        | (203, 0, 113)
                        | (224..=255, _, _)
                )
}
