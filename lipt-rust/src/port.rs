// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use bytes::Bytes;
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
};
use tokio::io::unix::AsyncFd;

pub struct Port {
    fd: AsyncFd<File>,
    utun: bool,
}
impl Port {
    pub fn new(fd: i32, utun: bool) -> Result<Self> {
        ensure!(fd >= 3, "packet fd must be inherited");
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(dup) };
        let flags = unsafe { libc::fcntl(dup, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(dup, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // The owned duplicate remains open for the lifetime of AsyncFd.
        Ok(Self {
            fd: unsafe { AsyncFd::register(file) }?,
            utun,
        })
    }
    pub async fn recv(&self) -> Result<Bytes> {
        let mut buf = [0u8; 1285];
        let n = self
            .fd
            .async_io(tokio::io::Interest::READABLE, |f| {
                let n = unsafe { libc::read(f.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            })
            .await?;
        let i = if self.utun { 4 } else { 0 };
        ensure!(n > i && n - i <= 1280, "invalid packet fd read");
        if self.utun {
            let family = i32::from_be_bytes(buf[..4].try_into()?);
            ensure!(
                matches!(
                    (family, buf[4] >> 4),
                    (libc::AF_INET, 4) | (libc::AF_INET6, 6)
                ),
                "utun family"
            )
        }
        Ok(Bytes::copy_from_slice(&buf[i..n]))
    }
    pub async fn send(&self, p: &[u8]) -> Result<()> {
        let mut framed = Vec::new();
        let data = if self.utun {
            let family = if p[0] >> 4 == 4 {
                libc::AF_INET
            } else {
                libc::AF_INET6
            };
            framed.extend(family.to_be_bytes());
            framed.extend(p);
            &framed
        } else {
            p
        };
        let n = self
            .fd
            .async_io(tokio::io::Interest::WRITABLE, |f| {
                let n = unsafe { libc::write(f.as_raw_fd(), data.as_ptr().cast(), data.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            })
            .await?;
        ensure!(n == data.len(), "short packet write");
        Ok(())
    }
}
