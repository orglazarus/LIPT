// SPDX-License-Identifier: MPL-2.0
use crate::wire::*;
use anyhow::{Result, anyhow, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use std::future::Future;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinSet,
};

pub type Input = mpsc::Sender<Result<Frame>>;
pub struct Write {
    pub frame: Frame,
    done: Option<oneshot::Sender<()>>,
}
impl Write {
    pub fn complete(self) {
        if let Some(done) = self.done {
            let _ = done.send(());
        }
    }
}
pub struct Writes {
    control: mpsc::Receiver<Write>,
    data: mpsc::Receiver<Write>,
}
impl Writes {
    pub fn ready_ip(&mut self) -> Option<Write> {
        if self.control.is_empty() {
            self.data.try_recv().ok()
        } else {
            None
        }
    }

    pub async fn next(&mut self) -> Result<Write> {
        tokio::select! {biased; w=self.control.recv()=>w, w=self.data.recv()=>w}
            .ok_or_else(|| anyhow!("link writer stopped"))
    }
}
#[derive(Clone)]
pub struct Sender {
    bounded_ip: bool,
    control: mpsc::Sender<Write>,
    data: mpsc::Sender<Write>,
}
pub struct Link {
    pub binding: [u8; 32],
    recv: mpsc::Receiver<Result<Frame>>,
    pub sender: Sender,
    pub jobs: JoinSet<()>,
    pub connection: Option<quinn::Connection>,
    pub endpoint: Option<quinn::Endpoint>,
}
impl Drop for Link {
    fn drop(&mut self) {
        if let Some(c) = &self.connection {
            c.close(0u32.into(), b"")
        }
        self.jobs.abort_all();
    }
}
impl Link {
    pub fn new(binding: [u8; 32]) -> (Self, Input, Writes) {
        Self::with_queues(binding, false)
    }
    pub fn h2(binding: [u8; 32]) -> (Self, Input, Writes) {
        Self::with_queues(binding, true)
    }
    fn with_queues(binding: [u8; 32], bounded_ip: bool) -> (Self, Input, Writes) {
        let (tx, recv) = mpsc::channel(if bounded_ip { 32 } else { 128 });
        let (control, c) = mpsc::channel(16);
        let (data, d) = mpsc::channel(if bounded_ip { 24 } else { 64 });
        (
            Self {
                binding,
                recv,
                sender: Sender { bounded_ip, control, data },
                jobs: JoinSet::new(),
                connection: None,
                endpoint: None,
            },
            tx,
            Writes {
                control: c,
                data: d,
            },
        )
    }
    pub fn task(&mut self, tx: &Input, f: impl Future<Output = Result<()>> + Send + 'static) {
        let out = tx.clone();
        self.jobs.spawn(async move {
            let e = f.await.err().unwrap_or_else(|| anyhow!("carrier ended"));
            let _ = out.send(Err(e)).await;
        });
    }
    pub async fn recv(&mut self) -> Result<Frame> {
        self.recv
            .recv()
            .await
            .ok_or_else(|| anyhow!("carrier closed"))?
    }
    pub async fn send(&self, k: u8, data: Bytes) -> Result<()> {
        self.sender.send(k, data).await
    }
}
impl Sender {
    pub async fn queue_ip(&self, packet: Bytes) -> Result<bool> {
        if self.bounded_ip {
            // Reserve four slots for ACKs and short interactive packets. Preserve
            // FIFO for admitted packets. At saturation, signal congestion at IP
            // ingress instead of parking the TUN reader behind a bulk TCP flow.
            let reserve = if packet.len() > 192 { 4 } else { 0 };
            if self.data.capacity() <= reserve {
                tokio::task::yield_now().await;
                if self.data.is_closed() { bail!("IP writer stopped"); }
                if self.data.capacity() <= reserve { return Ok(false); }
            }
            return match self.data.try_send(Write { frame: Frame(IP, packet), done: None }) {
                Ok(()) => Ok(true),
                Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
                Err(mpsc::error::TrySendError::Closed(_)) => bail!("IP writer stopped"),
            };
        }
        self.data.send(Write { frame: Frame(IP, packet), done: None }).await
            .map_err(|_| anyhow!("IP writer stopped"))?;
        Ok(true)
    }

    pub async fn send(&self, k: u8, data: Bytes) -> Result<()> {
        let (done, ack) = oneshot::channel();
        let q = if k == IP { &self.data } else { &self.control };
        q.send(Write {
            frame: Frame(k, data),
            done: Some(done),
        })
        .await
        .map_err(|_| anyhow!("writer closed"))?;
        ack.await?;
        Ok(())
    }
}
pub async fn deliver(tx: &Input, f: Frame) -> Result<()> {
    tx.send(Ok(f)).await.map_err(|_| anyhow!("session closed"))
}
pub async fn frames(
    mut r: impl AsyncRead + Unpin,
    tx: Input,
    allowed: fn(&Frame) -> bool,
) -> Result<()> {
    loop {
        let f = Frame::read(&mut r).await?;
        ensure!(allowed(&f), "unexpected stream frame");
        deliver(&tx, f).await?
    }
}
pub async fn stream_writer(mut w: impl AsyncWrite + Unpin, mut writes: Writes) -> Result<()> {
    loop {
        let cmd = writes.next().await?;
        w.write_all(&cmd.frame.wire()).await?;
        w.flush().await?;
        cmd.complete()
    }
}
pub struct Parser(BytesMut);
impl Parser {
    pub fn new() -> Self {
        Self(BytesMut::new())
    }
    pub async fn feed(&mut self, chunk: &[u8], tx: &Input) -> Result<()> {
        self.feed_h2(chunk, tx, false).await
    }
    pub async fn feed_h2(&mut self, chunk: &[u8], tx: &Input, padding: bool) -> Result<()> {
        self.0.extend_from_slice(chunk);
        while self.0.len() >= 4 {
            if let Some(size) = crate::h2_padding::length(&self.0[..4], padding)? {
                if self.0.len() < 4 + size {
                    break;
                }
                self.0.advance(4 + size);
                continue;
            }
            let (k, n) = length(&self.0[..4])?;
            if self.0.len() < 4 + n {
                break;
            }
            self.0.advance(4);
            deliver(tx, Frame(k, self.0.split_to(n).freeze())).await?;
        }
        if self.0.len() > 32772 {
            bail!("oversized HTTP body fragment")
        }
        Ok(())
    }
}

#[cfg(test)]
mod h2_queue_tests {
    use super::*;
    #[tokio::test]
    async fn burst_leaves_space_for_short_packets_and_control() {
        let (link, _input, mut writes) = Link::h2([0; 32]);
        for _ in 0..20 {
            assert!(link.sender.queue_ip(Bytes::from(vec![1; 1280])).await.unwrap());
        }
        assert!(!link.sender.queue_ip(Bytes::from(vec![2; 1280])).await.unwrap());
        for _ in 0..4 {
            assert!(link.sender.queue_ip(Bytes::from_static(b"ack")).await.unwrap());
        }
        assert!(!link.sender.queue_ip(Bytes::from_static(b"full")).await.unwrap());
        let sender = link.sender.clone();
        let probe = tokio::spawn(async move { sender.send(PING, Bytes::from_static(b"hi")).await });
        tokio::task::yield_now().await;
        let frame = writes.next().await.unwrap();
        assert_eq!(frame.frame.0, PING);
        frame.complete();
        probe.await.unwrap().unwrap();
        for _ in 0..20 { assert_eq!(writes.next().await.unwrap().frame.1.len(), 1280); }
        for _ in 0..4 { assert_eq!(&writes.next().await.unwrap().frame.1[..], b"ack"); }
        drop(writes);
        assert!(link.sender.queue_ip(Bytes::from_static(b"x")).await.is_err());
    }
}
