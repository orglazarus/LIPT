// SPDX-License-Identifier: MPL-2.0
use anyhow::{Context, Result, ensure};
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

pub(crate) fn derive(root: &[u8], cert: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, root);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"LIPT relay credential v1\0");
    ctx.update(cert);
    ctx.sign()
}

#[cfg(target_os = "macos")]
fn root_key(create: bool) -> Result<Zeroizing<[u8; 32]>> {
    unsafe extern "C" {
        fn lipt_relay_root(out: *mut u8, create: libc::c_int) -> libc::c_int;
    }
    let mut key = Zeroizing::new([0; 32]);
    let status = unsafe { lipt_relay_root(key.as_mut_ptr(), i32::from(create)) };
    ensure!(
        status == 0,
        "relay Keychain enrollment unavailable (OSStatus {status})"
    );
    Ok(key)
}

pub fn load_personal(c: &mut crate::config::Config) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        c.relay_master = Some(STANDARD.encode(root_key(false)?.as_slice()));
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = c;
        anyhow::bail!("personal relay enrollment requires macOS")
    }
}

// Provision one entry, forwarding only its derived credential to the operator-selected consumer.
#[cfg(target_os = "macos")]
pub fn provision(args: &[std::ffi::OsString]) -> Result<()> {
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
    };
    let [cert, sep, program, rest @ ..] = args else {
        anyhow::bail!("relay-access CERT.der -- RECEIVER [ARGS]")
    };
    ensure!(sep == "--", "missing receiver separator");
    let mut data = Vec::new();
    std::fs::File::open(cert)?
        .take(8193)
        .read_to_end(&mut data)?;
    ensure!(
        !data.is_empty() && data.len() <= 8192,
        "invalid entry certificate size"
    );
    crate::tls::client_with_root(&STANDARD.encode(&data), "h2")?;
    let delegated = derive(root_key(true)?.as_slice(), &data);
    let token = Zeroizing::new(STANDARD.encode(delegated.as_ref()));
    let mut receiver = Command::new(program)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let mut sink = receiver.stdin.take().context("receiver pipe")?;
    let delivery = sink.write_all(token.as_bytes());
    drop(sink);
    let status = receiver.wait()?;
    delivery?;
    ensure!(status.success(), "relay enrollment receiver failed");
    Ok(())
}
