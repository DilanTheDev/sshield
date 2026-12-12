//! sshield-core: everything that is not UI.
//!
//! * [`model`]     – hosts, groups, identities, snippets, settings
//! * [`vault`]     – Argon2id + XChaCha20-Poly1305 encrypted library file
//! * [`vpn`]       – OpenVPN / WireGuard enforcement ("SSH only via the tunnel")
//! * [`ssh`]       – connections, jump hosts, shell sessions, exec
//! * [`forward`]   – local / remote / dynamic (SOCKS5) port forwarding
//! * [`sftp`]      – file browser backend
//! * [`sshconfig`] – import from `~/.ssh/config`

pub mod containers;
#[cfg(feature = "devserver")]
pub mod devserver;
pub mod export;
pub mod forward;
pub mod model;
pub mod plain;
pub mod sftp;
pub mod share;
pub mod ssh;
pub mod sshconfig;
pub mod sync;
pub mod sysagent;
pub mod tailscale;
pub mod vault;
pub mod vpn;
pub mod x11;

pub use model::*;
pub use russh;
