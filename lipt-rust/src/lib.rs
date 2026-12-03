// SPDX-License-Identifier: MPL-2.0
//! LIPT/2 point-to-point IP engine. The caller supplies a signed route profile and a packet FD.
mod app;
pub mod config;
mod http;
mod h2_padding;
mod link;
mod native;
mod multihop;
pub mod relay_key;
mod net;
pub mod personal;
mod port;
pub mod profile_source;
mod public_h2;
mod session;
mod site_files;
mod tls;
pub mod wire;
pub use app::run;

#[cfg(test)]
mod tests;

#[cfg(target_os="macos")]
pub mod enrollment;

pub mod policy;

#[cfg(target_os="macos")]
mod split_dns;
#[cfg(target_os="macos")]
pub mod split_proxy;

#[cfg(target_os="android")]
mod android;

mod devices;
pub use devices::run_multi;
