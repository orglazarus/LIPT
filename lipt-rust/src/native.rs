// SPDX-License-Identifier: MPL-2.0
use crate::{link::*, wire::*};
use anyhow::{Result, ensure};
use quinn::Connection;

pub async fn attach(
    conn: Connection,
    client: bool,
    link: &mut Link,
    tx: Input,
    mut writes: Writes,
) -> Result<()> {
    let (mut ctrl, r) = if client {
        conn.open_bi().await?
    } else {
        conn.accept_bi().await?
    };
    ensure!(u64::from(r.id()) == 0, "control stream ID");
    link.task(
        &tx,
        frames(r, tx.clone(), |f| !matches!(f.0, IP | PING | PONG)),
    );
    let c = conn.clone();
    let sink = tx.clone();
    link.task(&tx, async move {
        let r = c.accept_uni().await?;
        ensure!(
            u64::from(r.id()) == if client { 3 } else { 2 },
            "data stream ID"
        );
        frames(r, sink, |f| f.0 == IP && f.1.len() > 1024).await
    });
    let c = conn.clone();
    let sink = tx.clone();
    link.task(&tx, async move {
        loop {
            deliver(&sink, Frame::datagram(c.read_datagram().await?)?).await?
        }
    });
    link.task(&tx, async move {
        let mut large = None;
        loop {
            let cmd = writes.next().await?;
            let f = &cmd.frame;
            let raw = f.wire();
            match f.0 {
                IP if f.1.len() > 1024 => {
                    if large.is_none() {
                        large = Some(conn.open_uni().await?)
                    }
                    large.as_mut().unwrap().write_all(&raw).await?
                }
                IP | PING | PONG => {
                    ensure!(f.1.len() <= 1024, "datagram size");
                    conn.send_datagram_wait(raw.into()).await?
                }
                _ => ctrl.write_all(&raw).await?,
            }
            cmd.complete()
        }
    });
    Ok(())
}
