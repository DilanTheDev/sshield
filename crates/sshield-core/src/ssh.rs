//! SSH connections: jump-host chains, VPN-pinned first hop, host-key TOFU,
//! password / key / keyboard-interactive auth, interactive shells and exec.

use crate::model::{Auth, Host, Identity, Library, VpnPolicy};
use crate::vpn::{self, VpnManager};
use crate::x11::X11;
use futures::future::BoxFuture;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::{
    self, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
};
use russh::{ChannelMsg, Disconnect};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("{0}")]
    Msg(String),
    #[error("host key rejected for {0}")]
    HostKeyRejected(String),
    #[error("authentication failed for {user}@{host}")]
    AuthFailed { user: String, host: String },
    #[error("cancelled")]
    Cancelled,
    #[error("ssh: {0}")]
    Ssh(#[from] russh::Error),
    #[error("vpn: {0}")]
    Vpn(#[from] vpn::VpnError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
pub type Result<T> = std::result::Result<T, SshError>;

fn msg<T: Into<String>>(s: T) -> SshError {
    SshError::Msg(s.into())
}

/// What the UI is asked when an unknown / changed host key is seen.
#[derive(Clone, Debug)]
pub struct HostKeyQuery {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    /// True when a *different* key is already on record (possible MITM).
    pub changed: bool,
}

/// Callbacks into the UI. Implemented by the app; tests supply canned answers.
pub trait Interactor: Send + Sync + 'static {
    fn confirm_host_key(&self, q: HostKeyQuery) -> BoxFuture<'static, bool>;
    /// Ask for a secret (password, passphrase, OTP). `None` = cancelled.
    fn prompt(&self, prompt: String, echo: bool) -> BoxFuture<'static, Option<String>>;
}

/// Shared table for `-R` forwards: (bind address, port) -> local destination.
pub type RemoteTargets = Arc<Mutex<HashMap<(String, u32), (String, u16)>>>;

/// Where forwarded agent requests (`ssh -A`) are answered.
#[derive(Clone)]
pub enum AgentForward {
    /// Relay to the system agent.
    System,
    /// The built-in agent holding the keychain's keys.
    Vault(UnboundedSender<tokio::io::DuplexStream>),
}

pub struct ClientHandler {
    host: String,
    port: u16,
    known_hosts: PathBuf,
    interactor: Arc<dyn Interactor>,
    remote_targets: RemoteTargets,
    banner: Arc<Mutex<Option<String>>>,
    /// Why the host key was refused, when we can say more than "rejected".
    reject_reason: Arc<Mutex<Option<String>>>,
    agent_forward: Option<AgentForward>,
    x11: Option<Arc<X11>>,
}

// ------------------------------------------------- host certificate authorities

/// One `@cert-authority` line of the known-hosts file.
#[derive(Clone, Debug, PartialEq)]
pub struct CertAuthority {
    pub patterns: String,
    pub key: String,
    pub fingerprint: String,
}

/// OpenSSH host pattern match: comma separated, `*`/`?` wildcards, `!` negation.
pub fn host_pattern_matches(patterns: &str, host: &str, port: u16) -> bool {
    fn glob(p: &[u8], t: &[u8]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some(b'*'), _) => glob(&p[1..], t) || (!t.is_empty() && glob(p, &t[1..])),
            (Some(b'?'), Some(_)) => glob(&p[1..], &t[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => glob(&p[1..], &t[1..]),
            _ => false,
        }
    }
    let bracketed = format!("[{host}]:{port}");
    let mut hit = false;
    for pat in patterns.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (neg, pat) = match pat.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pat),
        };
        let m = glob(pat.as_bytes(), bracketed.as_bytes())
            || (port == 22 && glob(pat.as_bytes(), host.as_bytes()));
        if m && neg {
            return false;
        }
        hit |= m;
    }
    hit
}

/// Certificate authorities trusted for host certificates.
pub fn cert_authorities(known_hosts: &std::path::Path) -> Vec<CertAuthority> {
    let text = std::fs::read_to_string(known_hosts).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            if it.next()? != "@cert-authority" {
                return None;
            }
            let patterns = it.next()?.to_string();
            let key = format!("{} {}", it.next()?, it.next()?);
            let fingerprint = keys::PublicKey::from_openssh(&key)
                .ok()?
                .fingerprint(HashAlg::Sha256)
                .to_string();
            Some(CertAuthority {
                patterns,
                key,
                fingerprint,
            })
        })
        .collect()
}

/// Trust `key` (an OpenSSH public key line) to sign host certificates for `patterns`.
pub fn add_cert_authority(
    known_hosts: &std::path::Path,
    patterns: &str,
    key: &str,
) -> std::result::Result<CertAuthority, String> {
    let patterns = patterns.trim();
    if patterns.is_empty() || patterns.contains(char::is_whitespace) {
        return Err(
            "host pattern must not be empty or contain spaces (use * for all hosts)".into(),
        );
    }
    let parsed = keys::PublicKey::from_openssh(key.trim())
        .map_err(|e| format!("not an OpenSSH public key: {e}"))?;
    let line = parsed.to_openssh().map_err(|e| e.to_string())?;
    let mut parts = line.split_whitespace();
    let key = format!(
        "{} {}",
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default()
    );
    let ca = CertAuthority {
        patterns: patterns.to_string(),
        fingerprint: parsed.fingerprint(HashAlg::Sha256).to_string(),
        key,
    };
    if cert_authorities(known_hosts).contains(&ca) {
        return Ok(ca);
    }
    if let Some(p) = known_hosts.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let mut text = std::fs::read_to_string(known_hosts).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("@cert-authority {} {}\n", ca.patterns, ca.key));
    std::fs::write(known_hosts, text).map_err(|e| e.to_string())?;
    Ok(ca)
}

/// Stop trusting a certificate authority.
pub fn remove_cert_authority(
    known_hosts: &std::path::Path,
    ca: &CertAuthority,
) -> std::result::Result<(), String> {
    let text = std::fs::read_to_string(known_hosts).map_err(|e| e.to_string())?;
    let keep: Vec<&str> = text
        .lines()
        .filter(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            !(f.len() >= 4
                && f[0] == "@cert-authority"
                && f[1] == ca.patterns
                && format!("{} {}", f[2], f[3]) == ca.key)
        })
        .collect();
    let mut out = keep.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    std::fs::write(known_hosts, out).map_err(|e| e.to_string())
}

/// Decide whether a host certificate is acceptable: signed by a CA we trust for this host,
/// currently valid, issued as a host certificate, and naming this host.
pub fn verify_host_certificate(
    cert: &Certificate,
    host: &str,
    port: u16,
    cas: &[CertAuthority],
    now_unix: u64,
) -> std::result::Result<(), String> {
    use russh::keys::ssh_key::certificate::CertType;
    if cert.cert_type() != CertType::Host {
        return Err("the server presented a user certificate as its host key".into());
    }
    let fps: Vec<keys::ssh_key::Fingerprint> = cas
        .iter()
        .filter(|ca| host_pattern_matches(&ca.patterns, host, port))
        .filter_map(|ca| keys::PublicKey::from_openssh(&ca.key).ok())
        .map(|k| k.fingerprint(HashAlg::Sha256))
        .collect();
    if fps.is_empty() {
        return Err(format!(
            "the server uses a host certificate signed by {}, but no certificate authority is trusted for {host}. Add the CA under Keychain if you trust it.",
            cert.signature_key().fingerprint(HashAlg::Sha256)
        ));
    }
    cert.validate_at(now_unix, fps.iter()).map_err(|_| {
        "the server's host certificate is expired, not yet valid, or not signed by a trusted certificate authority".to_string()
    })?;
    let principals = cert.valid_principals();
    if !principals.is_empty() && !principals.iter().any(|p| p.eq_ignore_ascii_case(host)) {
        return Err(format!(
            "the server's host certificate is for {}, not {host}",
            principals.join(", ")
        ));
    }
    if !cert.critical_options().is_empty() {
        return Err("the server's host certificate has options sshield does not understand".into());
    }
    Ok(())
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn auth_banner(
        &mut self,
        banner: &str,
        _s: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        *self.banner.lock().unwrap() = Some(banner.to_string());
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let key = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(cert) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let cas = cert_authorities(&self.known_hosts);
                return match verify_host_certificate(cert, &self.host, self.port, &cas, now) {
                    Ok(()) => Ok(true),
                    Err(e) => {
                        *self.reject_reason.lock().unwrap() = Some(e);
                        Ok(false)
                    }
                };
            }
        };
        let changed = match keys::known_hosts::check_known_hosts_path(
            &self.host,
            self.port,
            key,
            &self.known_hosts,
        ) {
            Ok(true) => return Ok(true),
            Ok(false) => false,
            Err(russh::keys::Error::KeyChanged { .. }) => true,
            Err(_) => false,
        };
        let q = HostKeyQuery {
            host: self.host.clone(),
            port: self.port,
            algorithm: key.algorithm().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            changed,
        };
        if self.interactor.confirm_host_key(q).await {
            if let Some(p) = self.known_hosts.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            // On "changed" the old line stays; the user must clean it up deliberately.
            // We only learn brand-new hosts, so a hijack is never silently overwritten.
            if !changed {
                let _ = keys::known_hosts::learn_known_hosts_path(
                    &self.host,
                    self.port,
                    key,
                    &self.known_hosts,
                );
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let target = self
            .remote_targets
            .lock()
            .unwrap()
            .get(&(connected_address.to_string(), connected_port))
            .cloned();
        match target {
            Some((h, p)) => {
                reply.accept().await;
                tokio::spawn(async move {
                    if let Ok(mut s) = TcpStream::connect((h.as_str(), p)).await {
                        let mut c = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut c).await;
                    }
                });
            }
            None => {
                let _ = reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        match self.agent_forward.clone() {
            // Only answer when the user turned agent forwarding on for this host.
            None => {
                let _ = reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
            Some(AgentForward::System) => {
                reply.accept().await;
                tokio::spawn(async move {
                    if let Ok(agent) = crate::sysagent::connect().await {
                        let mut local = agent.into_inner();
                        let mut c = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut local, &mut c).await;
                    }
                });
            }
            Some(AgentForward::Vault(tx)) => {
                reply.accept().await;
                let (ours, theirs) = tokio::io::duplex(64 * 1024);
                if tx.send(theirs).is_ok() {
                    tokio::spawn(async move {
                        let (mut ours, mut c) = (ours, channel.into_stream());
                        let _ = tokio::io::copy_bidirectional(&mut ours, &mut c).await;
                    });
                }
            }
        }
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        match self.x11.clone() {
            None => {
                let _ = reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
            Some(x11) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let _ = crate::x11::relay(channel.into_stream(), &x11).await;
                });
            }
        }
        Ok(())
    }
}

/// Start the built-in agent with the given keys; forwarded agent channels are sent to the
/// returned sender. The agent lives until the sender is dropped.
pub async fn spawn_vault_agent(
    keys: Vec<PrivateKey>,
) -> Result<UnboundedSender<tokio::io::DuplexStream>> {
    use russh::keys::agent::{client::AgentClient, server};
    let (tx, rx) = unbounded_channel::<tokio::io::DuplexStream>();
    let listener = Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|s| (Ok::<_, std::io::Error>(s), rx))
    }));
    tokio::spawn(async move {
        let _ = server::serve(listener, ()).await;
    });
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    tx.send(theirs).map_err(|_| msg("agent failed to start"))?;
    let mut client = AgentClient::connect(ours);
    for k in &keys {
        client
            .add_identity(k, &[])
            .await
            .map_err(|e| msg(format!("agent: {e}")))?;
    }
    Ok(tx)
}

/// Run a local command and return the first line it prints (the password).
pub async fn password_from_command(command: &str) -> Result<String> {
    let mut cmd = if cfg!(windows) {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/C", command]);
        c
    } else {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", command]);
        c
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // no console window
    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output())
        .await
        .map_err(|_| msg("password command timed out after 60 seconds"))?
        .map_err(|e| msg(format!("password command could not start: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let err: String = err.trim().chars().take(300).collect();
        return Err(msg(format!(
            "password command failed ({}){}",
            out.status,
            if err.is_empty() {
                String::new()
            } else {
                format!(": {err}")
            }
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let pw = text.lines().next().unwrap_or("").trim_end_matches('\r');
    if pw.is_empty() {
        return Err(msg("password command printed nothing"));
    }
    Ok(pw.to_string())
}

/// An authenticated SSH connection (plus any jump-host hops that carry it).
pub struct Connection {
    pub handle: Handle<ClientHandler>,
    pub label: String,
    pub banner: Option<String>,
    pub remote_targets: RemoteTargets,
    /// X11 forwarding state when the host asked for it and a local display exists.
    pub x11: Option<Arc<X11>>,
    /// Agent forwarding is available on this connection.
    pub agent_forward: bool,
    /// Problems that did not stop the connection (e.g. "no local X display").
    pub notes: Vec<String>,
    /// Keeps jump-host sessions alive for as long as this connection lives.
    _hops: Vec<Handle<ClientHandler>>,
}

impl Connection {
    pub async fn disconnect(&self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "bye", "en")
            .await;
    }
}

/// Everything needed to open connections.
#[derive(Clone)]
pub struct Connector {
    pub interactor: Arc<dyn Interactor>,
    pub known_hosts: PathBuf,
    pub vpn: Arc<VpnManager>,
    pub identities: Vec<Identity>,
    /// Effective VPN policy for this connect (already resolved per host).
    pub vpn_policy: Option<VpnPolicy>,
    pub connect_timeout: Duration,
}

/// Decide which VPN policy (if any) applies to `host`.
/// `Some(true)` demands a configured global policy; absence is an error, never a silent bypass.
pub fn effective_vpn(lib: &Library, host: &Host) -> Result<Option<VpnPolicy>> {
    let g = &lib.settings.vpn;
    let configured = vpn::expected_interface(g).is_some();
    match host.require_vpn {
        Some(false) => Ok(None),
        Some(true) if !(g.enabled || configured) => Err(msg(
            "this host requires a VPN but no VPN is configured in Settings",
        )),
        Some(true) => Ok(Some(VpnPolicy {
            enabled: true,
            ..g.clone()
        })),
        None if g.enabled => Ok(Some(g.clone())),
        None => Ok(None),
    }
}

impl Connector {
    pub fn new(
        lib: &Library,
        interactor: Arc<dyn Interactor>,
        vpn: Arc<VpnManager>,
        known_hosts: PathBuf,
        host: &Host,
    ) -> Result<Self> {
        Ok(Connector {
            interactor,
            known_hosts,
            vpn,
            identities: lib.identities.clone(),
            vpn_policy: effective_vpn(lib, host)?,
            connect_timeout: Duration::from_secs(20),
        })
    }

    fn config(&self, host: &Host) -> Arc<client::Config> {
        let ka = host.keepalive_secs;
        // Ask for a host certificate only when a certificate authority is trusted for this
        // host (as OpenSSH does); otherwise the server proves itself with its plain key.
        let mut preferred = russh::Preferred::default();
        if cert_authorities(&self.known_hosts)
            .iter()
            .any(|ca| host_pattern_matches(&ca.patterns, &host.hostname, host.port))
        {
            preferred.host_key_certificates = preferred.key.clone();
        }
        Arc::new(client::Config {
            preferred,
            keepalive_interval: (ka > 0).then(|| Duration::from_secs(ka as u64)),
            keepalive_max: 3,
            nodelay: true,
            inactivity_timeout: None,
            ..Default::default()
        })
    }

    /// Connect through `chain` (outermost first) to `host`.
    pub async fn connect(&self, host: &Host, chain: &[Host]) -> Result<Connection> {
        let hops: Vec<&Host> = chain.iter().chain(std::iter::once(host)).collect();
        let mut parents: Vec<Handle<ClientHandler>> = vec![];
        let mut last: Option<(Handle<ClientHandler>, RemoteTargets, Option<String>)> = None;
        let mut notes = vec![];

        // Forwarding applies to the destination only, never to jump hosts.
        let x11 = if host.forward_x11 {
            match X11::prepare().await {
                Ok(x) => Some(Arc::new(x)),
                Err(e) => {
                    notes.push(format!("X11 forwarding is off: {e}"));
                    None
                }
            }
        } else {
            None
        };
        let agent_forward = if host.forward_agent {
            if matches!(host.auth, Auth::Agent) {
                Some(AgentForward::System)
            } else {
                let keys: Vec<PrivateKey> = self
                    .identities
                    .iter()
                    .filter_map(|i| {
                        keys::decode_secret_key(&i.private_key, i.passphrase.as_deref()).ok()
                    })
                    .collect();
                if keys.is_empty() {
                    notes.push("Agent forwarding is off: the keychain has no usable keys".into());
                    None
                } else {
                    Some(AgentForward::Vault(spawn_vault_agent(keys).await?))
                }
            }
        } else {
            None
        };

        for (i, h) in hops.iter().enumerate() {
            let is_last = i == hops.len() - 1;
            let remote_targets: RemoteTargets = Default::default();
            let banner = Arc::new(Mutex::new(None));
            let handler = ClientHandler {
                host: h.hostname.clone(),
                port: h.port,
                known_hosts: self.known_hosts.clone(),
                interactor: self.interactor.clone(),
                remote_targets: remote_targets.clone(),
                banner: banner.clone(),
                reject_reason: Default::default(),
                agent_forward: if is_last { agent_forward.clone() } else { None },
                x11: if is_last { x11.clone() } else { None },
            };
            let cfg = self.config(h);
            let mut handle = if let Some((prev, ..)) = last.take() {
                let ch = prev
                    .channel_open_direct_tcpip(h.hostname.clone(), h.port as u32, "127.0.0.1", 0)
                    .await
                    .map_err(|e| {
                        msg(format!(
                            "jump host could not reach {}:{}: {e}",
                            h.hostname, h.port
                        ))
                    })?;
                parents.push(prev);
                self.finish_connect(cfg, ch.into_stream(), handler, h)
                    .await?
            } else {
                let tcp = self.first_hop(h).await?;
                self.finish_connect(cfg, tcp, handler, h).await?
            };
            self.authenticate(&mut handle, h, i == hops.len() - 1)
                .await?;
            let b = banner.lock().unwrap().clone();
            last = Some((handle, remote_targets, b));
        }
        let (handle, remote_targets, banner) = last.expect("at least one hop");
        Ok(Connection {
            handle,
            label: host.label.clone(),
            banner,
            remote_targets,
            x11,
            agent_forward: agent_forward.is_some(),
            notes,
            _hops: parents,
        })
    }

    async fn first_hop(&self, h: &Host) -> Result<TcpStream> {
        let fut = async {
            match &self.vpn_policy {
                Some(p) => {
                    Ok::<_, SshError>(vpn::connect_via(&self.vpn, p, &h.hostname, h.port).await?)
                }
                None => Ok(TcpStream::connect((h.hostname.as_str(), h.port)).await?),
            }
        };
        match tokio::time::timeout(self.connect_timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err(msg(format!(
                "timed out connecting to {}:{}",
                h.hostname, h.port
            ))),
        }
    }

    async fn finish_connect<S>(
        &self,
        cfg: Arc<client::Config>,
        s: S,
        handler: ClientHandler,
        h: &Host,
    ) -> Result<Handle<ClientHandler>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let reason = handler.reject_reason.clone();
        match client::connect_stream(cfg, s, handler).await {
            Ok(x) => Ok(x),
            Err(russh::Error::UnknownKey) => match reason.lock().unwrap().take() {
                Some(why) => Err(msg(why)),
                None => Err(SshError::HostKeyRejected(h.hostname.clone())),
            },
            Err(e) => Err(e.into()),
        }
    }

    fn load_identity(&self, id: &str) -> Result<(PrivateKey, Option<Certificate>)> {
        let ident = self
            .identities
            .iter()
            .find(|i| i.id == id)
            .ok_or_else(|| msg("identity not found in library"))?;
        let key = keys::decode_secret_key(&ident.private_key, ident.passphrase.as_deref())
            .map_err(|e| msg(format!("cannot read key '{}': {e}", ident.name)))?;
        let cert = match ident.certificate.as_deref().map(str::trim) {
            Some(c) if !c.is_empty() => Some(
                parse_user_certificate(c, &key)
                    .map_err(|e| msg(format!("certificate of key '{}': {e}", ident.name)))?,
            ),
            _ => None,
        };
        Ok((key, cert))
    }

    /// Try every key the system agent offers (most servers allow about six attempts).
    async fn auth_agent(&self, handle: &mut Handle<ClientHandler>, user: &str) -> Result<bool> {
        let mut agent = crate::sysagent::connect().await.map_err(msg)?;
        let ids = agent
            .request_identities()
            .await
            .map_err(|e| msg(format!("SSH agent: {e}")))?;
        if ids.is_empty() {
            return Err(msg(
                "the SSH agent holds no keys (add one with ssh-add, or unlock your password manager)",
            ));
        }
        let hash = handle.best_supported_rsa_hash().await?.flatten();
        for id in ids.into_iter().take(5) {
            let r = match id {
                AgentIdentity::PublicKey { key, .. } => {
                    handle
                        .authenticate_publickey_with(user, key, hash, &mut agent)
                        .await
                }
                AgentIdentity::Certificate { certificate, .. } => {
                    handle
                        .authenticate_certificate_with(user, certificate, hash, &mut agent)
                        .await
                }
            };
            match r {
                Ok(AuthResult::Success) => return Ok(true),
                Ok(AuthResult::Failure { .. }) => {}
                // e.g. the user did not touch the security key: try the next one
                Err(_) => {}
            }
        }
        Ok(false)
    }

    async fn authenticate(
        &self,
        handle: &mut Handle<ClientHandler>,
        h: &Host,
        _final: bool,
    ) -> Result<()> {
        let fail = || SshError::AuthFailed {
            user: h.username.clone(),
            host: h.hostname.clone(),
        };
        let mut kbd_allowed = true;
        let mut try_result = |r: AuthResult| -> Option<bool> {
            match r {
                AuthResult::Success => Some(true),
                AuthResult::Failure {
                    remaining_methods, ..
                } => {
                    kbd_allowed =
                        remaining_methods.contains(&russh::MethodKind::KeyboardInteractive);
                    None
                }
            }
        };
        match &h.auth {
            Auth::Password { password } => {
                if try_result(
                    handle
                        .authenticate_password(&h.username, password.clone())
                        .await?,
                )
                .is_some()
                {
                    return Ok(());
                }
            }
            Auth::Identity { id } => {
                let (key, cert) = self.load_identity(id)?;
                let r = match cert {
                    Some(cert) => {
                        handle
                            .authenticate_openssh_cert(&h.username, Arc::new(key), cert)
                            .await?
                    }
                    None => self.auth_key(handle, &h.username, key).await?,
                };
                if try_result(r).is_some() {
                    return Ok(());
                }
            }
            Auth::Agent => {
                if self.auth_agent(handle, &h.username).await? {
                    return Ok(());
                }
            }
            Auth::Command { command } => {
                let pw = password_from_command(command).await?;
                if try_result(handle.authenticate_password(&h.username, pw).await?).is_some() {
                    return Ok(());
                }
            }
            Auth::KeyFile { path, passphrase } => {
                let key = keys::load_secret_key(path, passphrase.as_deref())
                    .map_err(|e| msg(format!("cannot read key file {path}: {e}")))?;
                if try_result(self.auth_key(handle, &h.username, key).await?).is_some() {
                    return Ok(());
                }
            }
            Auth::Prompt => {
                // keyboard-interactive first (covers 2FA); fall back to password
                match self.keyboard_interactive(handle, &h.username).await? {
                    true => return Ok(()),
                    false => {
                        let pw = self
                            .interactor
                            .prompt(format!("Password for {}@{}", h.username, h.hostname), false)
                            .await
                            .ok_or(SshError::Cancelled)?;
                        if try_result(handle.authenticate_password(&h.username, pw).await?)
                            .is_some()
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
        // Server wants a second factor / only offers keyboard-interactive.
        if kbd_allowed
            && !matches!(h.auth, Auth::Prompt)
            && self.keyboard_interactive(handle, &h.username).await?
        {
            return Ok(());
        }
        Err(fail())
    }

    async fn auth_key(
        &self,
        handle: &mut Handle<ClientHandler>,
        user: &str,
        key: PrivateKey,
    ) -> Result<AuthResult> {
        let hash = handle.best_supported_rsa_hash().await?.flatten();
        Ok(handle
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
            .await?)
    }

    /// Returns Ok(true) on success, Ok(false) if the server doesn't do keyboard-interactive / refused.
    async fn keyboard_interactive(
        &self,
        handle: &mut Handle<ClientHandler>,
        user: &str,
    ) -> Result<bool> {
        let mut resp = handle
            .authenticate_keyboard_interactive_start(user, None)
            .await?;
        loop {
            match resp {
                KeyboardInteractiveAuthResponse::Success => return Ok(true),
                KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let mut answers = Vec::with_capacity(prompts.len());
                    for p in &prompts {
                        let mut text = String::new();
                        for part in [&name, &instructions] {
                            if !part.trim().is_empty() {
                                text.push_str(part.trim());
                                text.push('\n');
                            }
                        }
                        text.push_str(&p.prompt);
                        answers.push(
                            self.interactor
                                .prompt(text, p.echo)
                                .await
                                .ok_or(SshError::Cancelled)?,
                        );
                    }
                    resp = handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await?;
                }
            }
        }
    }
}

/// Parse an OpenSSH user certificate and check it belongs to `key`.
pub fn parse_user_certificate(
    text: &str,
    key: &PrivateKey,
) -> std::result::Result<Certificate, String> {
    let cert = Certificate::from_openssh(text.trim())
        .map_err(|e| format!("not an OpenSSH certificate ({e})"))?;
    if cert.public_key() != key.public_key().key_data() {
        return Err("it was issued for a different key".into());
    }
    Ok(cert)
}

/// Human summary of a certificate for the keychain UI.
pub fn describe_certificate(text: &str) -> std::result::Result<String, String> {
    let cert = Certificate::from_openssh(text.trim())
        .map_err(|e| format!("not an OpenSSH certificate ({e})"))?;
    let principals = if cert.valid_principals().is_empty() {
        "any user".to_string()
    } else {
        cert.valid_principals().join(", ")
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let state = if now < cert.valid_after() {
        "not valid yet"
    } else if now >= cert.valid_before() {
        "EXPIRED"
    } else {
        "valid"
    };
    Ok(format!(
        "{} · for {principals} · {state} · signed by {}",
        if cert.key_id().is_empty() {
            "certificate"
        } else {
            cert.key_id()
        },
        cert.signature_key().fingerprint(HashAlg::Sha256)
    ))
}

// ------------------------------------------------------------------ shell

pub enum ShellCmd {
    Input(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

#[derive(Debug)]
pub enum ShellEvent {
    Output(Vec<u8>),
    Exit(Option<u32>),
}

pub struct Shell {
    pub tx: UnboundedSender<ShellCmd>,
    pub rx: UnboundedReceiver<ShellEvent>,
}

/// Open an interactive shell with a PTY on `conn`.
pub async fn open_shell(conn: &Connection, host: &Host, cols: u32, rows: u32) -> Result<Shell> {
    let mut ch = conn.handle.channel_open_session().await?;
    ch.request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
        .await?;
    for (k, v) in &host.env {
        // servers commonly refuse unknown env; ignore the reply
        let _ = ch.set_env(false, k.clone(), v.clone()).await;
    }
    // Forwarding requests are best effort: a server that refuses them still gives a shell.
    if conn.agent_forward {
        let _ = ch.agent_forward(false).await;
    }
    if let Some(x) = &conn.x11 {
        let _ = ch
            .request_x11(
                false,
                false,
                crate::x11::COOKIE_PROTO,
                x.fake_cookie_hex(),
                0,
            )
            .await;
    }
    ch.request_shell(true).await?;
    if let Some(tmux) = host.tmux_command() {
        ch.data(format!("{tmux}\n").as_bytes()).await?;
    }
    for cmd in &host.startup {
        ch.data(format!("{cmd}\n").as_bytes()).await?;
    }
    let (cmd_tx, mut cmd_rx) = unbounded_channel::<ShellCmd>();
    let (ev_tx, ev_rx) = unbounded_channel::<ShellEvent>();
    tokio::spawn(async move {
        let mut exit: Option<u32> = None;
        loop {
            tokio::select! {
                m = ch.wait() => match m {
                    Some(ChannelMsg::Data { data }) => { let _ = ev_tx.send(ShellEvent::Output(data.to_vec())); }
                    Some(ChannelMsg::ExtendedData { data, .. }) => { let _ = ev_tx.send(ShellEvent::Output(data.to_vec())); }
                    Some(ChannelMsg::ExitStatus { exit_status }) => exit = Some(exit_status),
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                    _ => {}
                },
                c = cmd_rx.recv() => match c {
                    Some(ShellCmd::Input(b)) => { if ch.data_bytes(b).await.is_err() { break; } }
                    Some(ShellCmd::Resize { cols, rows }) => { let _ = ch.window_change(cols, rows, 0, 0).await; }
                    Some(ShellCmd::Close) | None => { let _ = ch.close().await; break; }
                }
            }
        }
        let _ = ev_tx.send(ShellEvent::Exit(exit));
    });
    Ok(Shell {
        tx: cmd_tx,
        rx: ev_rx,
    })
}

#[derive(Debug, Default, Clone)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: Option<u32>,
}

/// Run one command without a PTY and collect its output (used by snippets / multi-exec).
pub async fn exec(conn: &Connection, command: &str) -> Result<ExecOutput> {
    let mut ch = conn.handle.channel_open_session().await?;
    ch.exec(true, command.as_bytes().to_vec()).await?;
    let mut out = ExecOutput::default();
    while let Some(m) = ch.wait().await {
        match m {
            ChannelMsg::Data { data } => out.stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, .. } => out.stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => out.code = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok(out)
}

/// Fingerprint helper for UIs.
pub fn fingerprint_of(openssh_pubkey: &str) -> Option<String> {
    keys::PublicKey::from_openssh(openssh_pubkey)
        .ok()
        .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
}

/// Generate an Ed25519 key pair; returns (private OpenSSH PEM, public OpenSSH line).
pub fn generate_ed25519(comment: &str) -> Result<(String, String)> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| msg(e.to_string()))?;
    let kp = keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let mut key = PrivateKey::from(kp);
    key.set_comment(comment);
    let pem = key
        .to_openssh(keys::ssh_key::LineEnding::LF)
        .map_err(|e| msg(e.to_string()))?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|e| msg(e.to_string()))?;
    Ok((pem.to_string(), public))
}
