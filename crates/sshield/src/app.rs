use crate::agent;
use crate::sftp_view::SftpTab;
use crate::term::TermView;
use crate::theme::{self, c, Theme};
use eframe::egui::{self, Align, Layout, RichText};
use futures::future::BoxFuture;
use sshield_core::forward::{self, ForwardHandle};
use sshield_core::share::{self, Frame as ShareFrame, Role as ShareRole, ShareLink};
use sshield_core::ssh::{
    self, Connection, Connector, HostKeyQuery, Interactor, ShellCmd, ShellEvent,
};
use sshield_core::sync::{self as csync, SyncConfig};
use sshield_core::vault::{self, KdfCost, Vault};
use sshield_core::vpn::{self, VpnManager};
use sshield_core::*;
use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc::UnboundedSender, oneshot};

// ------------------------------------------------------------ messaging

pub struct SessionReady {
    conn: Arc<Connection>,
    shell: Option<(UnboundedSender<ShellCmd>, Receiver<ShellEvent>)>,
    forwards: Vec<ForwardHandle>,
    warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum HomeView {
    Hosts,
    Keychain,
    History,
    Tunnels,
}

#[derive(Clone, Copy, PartialEq)]
enum SyncMode {
    /// Pull if the server is ahead (and we have no local edits), push if we have edits.
    Auto,
    /// Replace the server copy with ours.
    Overwrite,
    /// Replace our copy with the server's.
    UseServer,
}

enum SyncMsg {
    Configured(SyncConfig, Option<u64>),
    Pushed(u64, u64),
    Conflict(u64),
    Downloaded(u64, Vec<u8>),
    Idle,
    Err(String),
}

enum UiMsg {
    HostKey(HostKeyQuery, oneshot::Sender<bool>),
    Secret {
        prompt: String,
        echo: bool,
        reply: oneshot::Sender<Option<String>>,
    },
    Session {
        tab: u64,
        res: Result<Box<SessionReady>, String>,
    },
    Unlocked(Result<Box<(Vault, Library)>, String>),
    Toast(String),
    /// Result of an update check; `manual` checks report "up to date".
    Update(Result<Option<crate::update::Release>, String>, bool),
    Sync(SyncMsg),
    ScheduleDone(Id, u64, String),
    Agent(u64, agent::Event),
    AgentDetected(agent::Provider, Option<String>),
    ShareStarted(u64, ShareLink, Result<share::Connection, String>),
    ShareJoined(Result<share::Connection, String>),
    /// Installer launched (Ok) or failed.
    InstallStarted(Result<(), String>),
}

struct UiInteractor {
    tx: Sender<UiMsg>,
    ctx: egui::Context,
}

impl Interactor for UiInteractor {
    fn confirm_host_key(&self, q: HostKeyQuery) -> BoxFuture<'static, bool> {
        let (r, rx) = oneshot::channel();
        let _ = self.tx.send(UiMsg::HostKey(q, r));
        self.ctx.request_repaint();
        Box::pin(async move { rx.await.unwrap_or(false) })
    }
    fn prompt(&self, prompt: String, echo: bool) -> BoxFuture<'static, Option<String>> {
        let (reply, rx) = oneshot::channel();
        let _ = self.tx.send(UiMsg::Secret {
            prompt,
            echo,
            reply,
        });
        self.ctx.request_repaint();
        Box::pin(async move { rx.await.ok().flatten() })
    }
}

enum Pending {
    HostKey(HostKeyQuery, Option<oneshot::Sender<bool>>),
    Secret {
        prompt: String,
        echo: bool,
        value: String,
        reply: Option<oneshot::Sender<Option<String>>>,
    },
}

// ----------------------------------------------------------------- tabs

enum TermState {
    Connecting,
    Ready,
    Closed(String),
}

/// A terminal we are broadcasting to other sshield users (end-to-end encrypted via the relay).
struct ShareHost {
    link: ShareLink,
    conn: share::Connection,
    allow_input: bool,
    guests: usize,
    last_size: (u16, u16),
    /// Random per sharing session; guests must echo it in `Input`, so frames captured from any
    /// other session (or replayed by the relay) are ignored.
    epoch: u64,
    /// Stale/replayed frames discarded by the relay-facing decryptor.
    rejected: u64,
}

/// A shared terminal we joined as a guest.
struct SharedTab {
    term: TermView,
    conn: share::Connection,
    allow_input: bool,
    closed: Option<String>,
    got_snapshot: bool,
    epoch: Option<u64>,
}

struct TermTab {
    share: Option<ShareHost>,
    host: Host,
    state: TermState,
    term: TermView,
    conn: Option<Arc<Connection>>,
    tx: Option<UnboundedSender<ShellCmd>>,
    ev_rx: Option<Receiver<ShellEvent>>,
    forwards: Vec<ForwardHandle>,
    log: Option<std::fs::File>,
    banner: Option<String>,
    warnings: Vec<String>,
    started: Instant,
    via: String,
}

enum SftpState {
    Connecting,
    Ready(Box<SftpTab>),
    Failed(String),
}

struct SftpEntry {
    host: Host,
    state: SftpState,
}

enum TabKind {
    Home,
    Term(Box<TermTab>),
    Sftp(Box<SftpEntry>),
    Shared(Box<SharedTab>),
}

struct Tab {
    id: u64,
    title: String,
    kind: TabKind,
}

// -------------------------------------------------------------- editors

struct HostEditor {
    host: Host,
    is_new: bool,
    auth_kind: usize,
    password: String,
    identity: String,
    keyfile: String,
    keypass: String,
    tags: String,
    startup: String,
    env: String,
    vpn_choice: usize,
    theme: String,
    error: String,
}

impl HostEditor {
    fn new(host: Host, is_new: bool) -> Self {
        let (auth_kind, password, identity, keyfile, keypass) = match &host.auth {
            Auth::Prompt => (
                0,
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ),
            Auth::Password { password } => (
                1,
                password.clone(),
                String::new(),
                String::new(),
                String::new(),
            ),
            Auth::Identity { id } => (2, String::new(), id.clone(), String::new(), String::new()),
            Auth::KeyFile { path, passphrase } => (
                3,
                String::new(),
                String::new(),
                path.clone(),
                passphrase.clone().unwrap_or_default(),
            ),
        };
        HostEditor {
            auth_kind,
            password,
            identity,
            keyfile,
            keypass,
            tags: host.tags.join(", "),
            startup: host.startup.join("\n"),
            env: host
                .env
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("\n"),
            vpn_choice: match host.require_vpn {
                None => 0,
                Some(true) => 1,
                Some(false) => 2,
            },
            theme: host.theme.clone().unwrap_or_default(),
            host,
            is_new,
            error: String::new(),
        }
    }

    fn build(&self) -> Result<Host, String> {
        let mut h = self.host.clone();
        if h.hostname.trim().is_empty() {
            return Err("Hostname is required".into());
        }
        if h.label.trim().is_empty() {
            h.label = h.hostname.clone();
        }
        h.auth = match self.auth_kind {
            1 => Auth::Password {
                password: self.password.clone(),
            },
            2 if !self.identity.is_empty() => Auth::Identity {
                id: self.identity.clone(),
            },
            2 => return Err("Pick a key (create one under Keychain)".into()),
            3 if !self.keyfile.trim().is_empty() => Auth::KeyFile {
                path: self.keyfile.trim().into(),
                passphrase: (!self.keypass.is_empty()).then(|| self.keypass.clone()),
            },
            3 => return Err("Key file path is required".into()),
            _ => Auth::Prompt,
        };
        h.tags = self
            .tags
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        h.startup = self
            .startup
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        h.env = self
            .env
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .filter(|(k, _)| !k.is_empty())
            .collect();
        h.require_vpn = [None, Some(true), Some(false)][self.vpn_choice.min(2)];
        h.theme = (!self.theme.is_empty()).then(|| self.theme.clone());
        Ok(h)
    }
}

#[derive(PartialEq, Clone, Copy)]
enum SettingsTab {
    General,
    Vpn,
    Security,
    Highlights,
    About,
}

enum Action {
    Connect(Id),
    Sftp(Id),
    Edit(Id),
    Delete(Id),
    Duplicate(Id),
    Favorite(Id),
}

struct ChatMsg {
    user: bool,
    error: bool,
    text: String,
    /// What was attached to a user message (shown as a small note).
    note: String,
}

/// State of the docked coding-agent sidebar.
struct AgentUi {
    provider: agent::Provider,
    input: String,
    msgs: Vec<ChatMsg>,
    session: Option<String>,
    running: Option<agent::Running>,
    /// Bumped per question so late events from a stopped run are ignored.
    turn: u64,
    /// None = not checked yet, Some(None) = CLI not found, Some(Some(v)) = installed.
    installed: Option<Option<String>>,
    detect_started: bool,
    ctx_screen: bool,
    selection: Option<String>,
    focus_input: bool,
}

impl AgentUi {
    fn new() -> Self {
        AgentUi {
            provider: agent::Provider::Claude,
            input: String::new(),
            msgs: vec![],
            session: None,
            running: None,
            turn: 0,
            installed: None,
            detect_started: false,
            ctx_screen: false,
            selection: None,
            focus_input: false,
        }
    }
}

pub struct App {
    rt: tokio::runtime::Handle,
    ctx: egui::Context,
    tx: Sender<UiMsg>,
    rx: Receiver<UiMsg>,
    vpn: Arc<VpnManager>,
    data_dir: PathBuf,

    // vault
    vault: Option<Vault>,
    lib: Library,
    dirty: bool,
    unlocking: bool,
    pw: String,
    pw2: String,
    lock_error: String,

    // ui state
    theme: Theme,
    tabs: Vec<Tab>,
    active: usize,
    next_id: u64,
    pending: VecDeque<Pending>,
    toasts: Vec<(String, Instant)>,
    update: Option<crate::update::Release>,
    installing: bool,
    sync: SyncConfig,
    sync_busy: bool,
    sync_gen: u64,
    sync_conflict: Option<u64>,
    sync_status: String,
    sync_url_in: String,
    sync_acct_in: String,
    sync_pw_in: String,
    search: String,
    quick: String,
    editor: Option<HostEditor>,
    show_settings: bool,
    settings_tab: SettingsTab,
    show_snippets: bool,
    show_schedules: bool,
    show_agent: bool,
    home_view: HomeView,
    history_q: String,
    compose: String,
    ctrl_armed: bool,
    show_join: bool,
    share_dialog: Option<u64>,
    share_server_in: String,
    join_link_in: String,
    share_status: String,
    agent: AgentUi,
    sched_running: Vec<Id>,
    sched_name: String,
    sched_host: usize,
    sched_cmd: String,
    sched_delay: u32,
    sched_unit: u8,
    sched_repeat: bool,
    snippet_draft: (String, String),
    palette: Option<String>,
    broadcast: bool,
    applied_font: String,
    vpn_status: (Instant, Option<bool>),
    vpn_test_target: String,
    new_pw: String,
    key_name: String,
    key_import: String,
    key_pass: String,
    key_error: String,
    new_highlight: (String, u32),
    confirm_delete: Option<Id>,
    sel_identity: Option<Id>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: tokio::runtime::Handle) -> Self {
        let (tx, rx) = channel();
        let data_dir = vault::data_dir();
        let lib = Library::default();
        let theme = theme::find(&lib.settings.theme);
        theme::apply_visuals(&cc.egui_ctx, &theme, lib.settings.accent, 1.0);
        // Ctrl +/-/scroll zoom the terminal font, not the whole UI.
        cc.egui_ctx.options_mut(|o| o.zoom_with_keyboard = false);
        App {
            rt,
            ctx: cc.egui_ctx.clone(),
            tx,
            rx,
            vpn: Arc::new(VpnManager::new()),
            data_dir,
            vault: None,
            lib,
            dirty: false,
            unlocking: false,
            pw: String::new(),
            pw2: String::new(),
            lock_error: String::new(),
            theme,
            tabs: vec![Tab {
                id: 0,
                title: "Hosts".into(),
                kind: TabKind::Home,
            }],
            active: 0,
            next_id: 1,
            pending: VecDeque::new(),
            toasts: vec![],
            update: None,
            installing: false,
            sync: SyncConfig::default(),
            sync_busy: false,
            sync_gen: 0,
            sync_conflict: None,
            sync_status: String::new(),
            sync_url_in: String::new(),
            sync_acct_in: String::new(),
            sync_pw_in: String::new(),
            search: String::new(),
            quick: String::new(),
            editor: None,
            show_settings: false,
            settings_tab: SettingsTab::General,
            show_snippets: false,
            show_schedules: false,
            show_agent: false,
            home_view: HomeView::Hosts,
            history_q: String::new(),
            compose: String::new(),
            ctrl_armed: false,
            show_join: false,
            share_dialog: None,
            share_server_in: String::new(),
            join_link_in: String::new(),
            share_status: String::new(),
            agent: AgentUi::new(),
            sched_running: vec![],
            sched_name: String::new(),
            sched_host: 0,
            sched_cmd: String::new(),
            sched_delay: 5,
            sched_unit: 0,
            sched_repeat: false,
            snippet_draft: Default::default(),
            palette: None,
            broadcast: false,
            applied_font: "\u{0}".into(),
            vpn_status: (Instant::now() - Duration::from_secs(60), None),
            vpn_test_target: String::new(),
            new_pw: String::new(),
            key_name: String::new(),
            key_import: String::new(),
            key_pass: String::new(),
            key_error: String::new(),
            new_highlight: (String::new(), 0xe0af68),
            confirm_delete: None,
            sel_identity: None,
        }
    }

    fn vault_path(&self) -> PathBuf {
        self.data_dir.join("vault.json")
    }
    fn known_hosts(&self) -> PathBuf {
        self.data_dir.join("known_hosts")
    }
    fn toast(&mut self, s: impl Into<String>) {
        self.toasts.push((s.into(), Instant::now()));
    }

    fn mutate(&mut self, f: impl FnOnce(&mut Library)) {
        f(&mut self.lib);
        self.dirty = true;
    }

    fn save_if_dirty(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let mut saved = false;
        if let Some(v) = &mut self.vault {
            v.set_mirror(
                (!self.lib.settings.sync_dir.trim().is_empty())
                    .then(|| PathBuf::from(self.lib.settings.sync_dir.trim())),
            );
            match v.save(&self.lib) {
                Ok(_) => saved = true,
                Err(e) => self
                    .toasts
                    .push((format!("Saving vault failed: {e}"), Instant::now())),
            }
        }
        if saved && self.sync.enabled() {
            self.sync.pending = true;
            self.sync_gen += 1;
            let _ = self.sync.save(&self.data_dir);
            self.sync_run(SyncMode::Auto);
        }
    }

    /// Talk to the sync server on a worker thread. Only ciphertext ever leaves this machine.
    fn sync_run(&mut self, mode: SyncMode) {
        if self.sync_busy || !self.sync.enabled() {
            return;
        }
        let Some(v) = &self.vault else { return };
        let bytes = match v.encrypted_bytes() {
            Ok(b) => b,
            Err(e) => {
                self.sync_status = format!("Sync: cannot read vault: {e}");
                return;
            }
        };
        self.sync_busy = true;
        self.sync_status = "Syncing…".into();
        let (cfg, tx, ctx, gen) = (
            self.sync.clone(),
            self.tx.clone(),
            self.ctx.clone(),
            self.sync_gen,
        );
        self.rt.spawn_blocking(move || {
            let r: Result<SyncMsg, String> = (|| {
                let push = |base: u64, force: bool| -> Result<SyncMsg, String> {
                    Ok(match csync::push(&cfg, &bytes, base, force)? {
                        csync::Push::Ok(rev) => SyncMsg::Pushed(rev, gen),
                        csync::Push::Conflict(rev) => SyncMsg::Conflict(rev),
                    })
                };
                match mode {
                    SyncMode::Overwrite => push(cfg.rev, true),
                    SyncMode::UseServer => match csync::pull(&cfg)? {
                        Some((rev, b)) => Ok(SyncMsg::Downloaded(rev, b)),
                        None => Err("the server has no vault for this account".into()),
                    },
                    SyncMode::Auto => match csync::head(&cfg)? {
                        Some(r) if r > cfg.rev => {
                            if cfg.pending {
                                Ok(SyncMsg::Conflict(r))
                            } else {
                                match csync::pull(&cfg)? {
                                    Some((rev, b)) => Ok(SyncMsg::Downloaded(rev, b)),
                                    None => Ok(SyncMsg::Idle),
                                }
                            }
                        }
                        _ if cfg.pending => push(cfg.rev, false),
                        _ => Ok(SyncMsg::Idle),
                    },
                }
            })();
            let _ = tx.send(UiMsg::Sync(r.unwrap_or_else(SyncMsg::Err)));
            ctx.request_repaint();
        });
    }

    fn on_sync(&mut self, m: SyncMsg) {
        if !matches!(m, SyncMsg::Configured(..)) {
            self.sync_busy = false;
        }
        match m {
            SyncMsg::Configured(cfg, remote) => {
                self.sync_busy = false;
                self.sync = cfg;
                let _ = self.sync.save(&self.data_dir);
                match remote {
                    None => {
                        self.sync.pending = true;
                        self.sync_run(SyncMode::Auto);
                    }
                    Some(r) => {
                        self.sync_conflict = Some(r);
                        self.sync_status =
                            "The server already has a vault for this account.".into();
                    }
                }
            }
            SyncMsg::Pushed(rev, gen) => {
                self.sync.rev = rev;
                self.sync.pending = gen != self.sync_gen;
                self.sync_conflict = None;
                let _ = self.sync.save(&self.data_dir);
                self.sync_status = format!("Synced (revision {rev})");
                if self.sync.pending {
                    self.sync_run(SyncMode::Auto);
                }
            }
            SyncMsg::Conflict(r) => {
                self.sync_conflict = Some(r);
                self.sync_status =
                    "Sync conflict: the server has changes from another device.".into();
            }
            SyncMsg::Downloaded(rev, bytes) => {
                let res = self.vault.as_ref().map(|v| {
                    v.decrypt_remote(&bytes)
                        .map(|lib| (lib, v.write_raw(&bytes)))
                });
                match res {
                    Some(Ok((lib, w))) => {
                        if let Err(e) = w {
                            self.sync_status = format!("Could not write vault: {e}");
                            return;
                        }
                        self.lib = lib;
                        self.sync.rev = rev;
                        self.sync.pending = false;
                        self.sync_conflict = None;
                        let _ = self.sync.save(&self.data_dir);
                        self.apply_theme();
                        self.sync_status = format!("Pulled changes from server (revision {rev})");
                        self.toast("Synced: loaded the newer vault from the server");
                    }
                    Some(Err(vault::VaultError::BadPassword)) => {
                        self.sync_status = "The server copy uses a different master password (changed on another device). Overwrite it from this device, or install fresh from the lock screen.".into();
                        self.sync_conflict = Some(rev);
                    }
                    Some(Err(e)) => self.sync_status = format!("Server vault unreadable: {e}"),
                    None => {}
                }
            }
            SyncMsg::Idle => self.sync_status = format!("Synced (revision {})", self.sync.rev),
            SyncMsg::Err(e) => self.sync_status = format!("Sync error: {e}"),
        }
    }

    /// Settings: derive credentials from the master password, then look at what the server has.
    fn sync_configure(&mut self) {
        let (url, acct, pw) = (
            self.sync_url_in.trim().to_string(),
            self.sync_acct_in.trim().to_string(),
            std::mem::take(&mut self.sync_pw_in),
        );
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        self.sync_busy = true;
        self.sync_status = "Connecting…".into();
        self.rt.spawn_blocking(move || {
            let r = (|| -> Result<SyncMsg, String> {
                if !url.starts_with("https://") && !url.starts_with("http://localhost") {
                    return Err("server URL must start with https://".into());
                }
                let token = csync::derive_token(&pw, &acct)?;
                let cfg = SyncConfig {
                    url,
                    account: acct,
                    token,
                    rev: 0,
                    pending: false,
                };
                let remote = csync::head(&cfg)?;
                Ok(SyncMsg::Configured(cfg, remote))
            })();
            let _ = tx.send(UiMsg::Sync(r.unwrap_or_else(SyncMsg::Err)));
            ctx.request_repaint();
        });
    }

    /// Lock screen on a new device: fetch the encrypted vault and adopt it.
    fn sync_download_new_device(&mut self) {
        let (url, acct, pw) = (
            self.sync_url_in.trim().to_string(),
            self.sync_acct_in.trim().to_string(),
            self.pw.clone(),
        );
        let (path, dir, tx, ctx) = (
            self.vault_path(),
            self.data_dir.clone(),
            self.tx.clone(),
            self.ctx.clone(),
        );
        self.unlocking = true;
        self.lock_error.clear();
        self.rt.spawn_blocking(move || {
            let r = (|| -> Result<(Vault, Library), String> {
                if !url.starts_with("https://") && !url.starts_with("http://localhost") {
                    return Err("server URL must start with https://".into());
                }
                let token = csync::derive_token(&pw, &acct)?;
                let mut cfg = SyncConfig {
                    url,
                    account: acct,
                    token,
                    rev: 0,
                    pending: false,
                };
                let (rev, bytes) =
                    csync::pull(&cfg)?.ok_or("No vault found on the server for this account.")?;
                let (v, lib) = Vault::adopt(&path, &bytes, &pw).map_err(|e| e.to_string())?;
                cfg.rev = rev;
                cfg.save(&dir).map_err(|e| e.to_string())?;
                Ok((v, lib))
            })();
            let _ = tx.send(UiMsg::Unlocked(r.map(Box::new)));
            ctx.request_repaint();
        });
    }

    fn apply_theme(&mut self) {
        self.theme = theme::find(&self.lib.settings.theme);
        theme::apply_visuals(
            &self.ctx,
            &self.theme,
            self.lib.settings.accent,
            self.lib.settings.ui_scale,
        );
        self.apply_font();
    }

    fn apply_font(&mut self) {
        let want = self.lib.settings.font_family.clone();
        if want == self.applied_font {
            return;
        }
        self.applied_font = want.clone();
        let mut fonts = egui::FontDefinitions::default();
        let mut candidates: Vec<String> = vec![];
        if std::path::Path::new(&want).is_file() {
            candidates.push(want);
        }
        candidates.extend(
            [
                r"C:\Windows\Fonts\CascadiaMono.ttf",
                r"C:\Windows\Fonts\consola.ttf",
                "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
            ]
            .map(String::from),
        );
        for p in candidates {
            if let Ok(bytes) = std::fs::read(&p) {
                fonts.font_data.insert(
                    "user_mono".into(),
                    Arc::new(egui::FontData::from_owned(bytes)),
                );
                fonts
                    .families
                    .entry(egui::FontFamily::Monospace)
                    .or_default()
                    .insert(0, "user_mono".into());
                break;
            }
        }
        // CJK / symbol fallbacks that ship with Windows, appended after the defaults
        for (name, p) in [
            ("win_yahei", r"C:\Windows\Fonts\msyh.ttc"),
            ("win_symbols", r"C:\Windows\Fonts\seguisym.ttf"),
        ] {
            if let Ok(bytes) = std::fs::read(p) {
                fonts
                    .font_data
                    .insert(name.into(), Arc::new(egui::FontData::from_owned(bytes)));
                for fam in [egui::FontFamily::Monospace, egui::FontFamily::Proportional] {
                    fonts.families.entry(fam).or_default().push(name.into());
                }
            }
        }
        self.ctx.set_fonts(fonts);
    }

    // ------------------------------------------------------------ vault

    fn check_update(&self, manual: bool) {
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        self.rt.spawn_blocking(move || {
            let _ = tx.send(UiMsg::Update(crate::update::check(), manual));
            ctx.request_repaint();
        });
    }

    fn install_update(&mut self) {
        let Some(rel) = self.update.clone() else {
            return;
        };
        match rel.installer_url {
            Some(url) if cfg!(windows) => {
                self.installing = true;
                let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
                self.rt.spawn_blocking(move || {
                    let _ = tx.send(UiMsg::InstallStarted(crate::update::download_and_run(&url)));
                    ctx.request_repaint();
                });
            }
            _ => self
                .ctx
                .open_url(egui::OpenUrl::new_tab(crate::update::RELEASES_PAGE)),
        }
    }

    fn do_unlock(&mut self, create: bool) {
        let (path, pw, tx, ctx) = (
            self.vault_path(),
            self.pw.clone(),
            self.tx.clone(),
            self.ctx.clone(),
        );
        self.unlocking = true;
        self.lock_error.clear();
        self.rt.spawn_blocking(move || {
            let r = if create {
                Vault::create(&path, &pw, &Library::default(), KdfCost::STRONG)
                    .map(|v| (v, Library::default()))
                    .map_err(|e| e.to_string())
            } else {
                Vault::unlock(&path, &pw).map_err(|e| e.to_string())
            };
            let _ = tx.send(UiMsg::Unlocked(r.map(Box::new)));
            ctx.request_repaint();
        });
    }

    fn lock(&mut self) {
        self.tabs.truncate(1);
        self.active = 0;
        self.vault = None;
        self.lib = Library::default();
        self.pw.clear();
        self.pw2.clear();
        self.show_settings = false;
        self.editor = None;
        self.sync = SyncConfig::default();
        self.sync_conflict = None;
        self.sync_status.clear();
    }

    // --------------------------------------------------------- sessions

    fn new_tab(&mut self, title: String, kind: TabKind) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab { id, title, kind });
        self.active = self.tabs.len() - 1;
        id
    }

    fn open_host(&mut self, host: Host) {
        self.mutate(|l| {
            if let Some(h) = l.hosts.iter_mut().find(|h| h.id == host.id) {
                h.last_connected = Some(now());
            }
        });
        let title = host.label.clone();
        let scrollback = self.lib.settings.scrollback;
        let tab = TermTab {
            host: host.clone(),
            state: TermState::Connecting,
            term: TermView::new(scrollback),
            share: None,
            conn: None,
            tx: None,
            ev_rx: None,
            forwards: vec![],
            log: None,
            banner: None,
            warnings: vec![],
            started: Instant::now(),
            via: String::new(),
        };
        let id = self.new_tab(title, TabKind::Term(Box::new(tab)));
        self.start_connect(id, host, true);
    }

    fn open_sftp(&mut self, host: Host) {
        let title = format!("SFTP · {}", host.label);
        let id = self.new_tab(
            title,
            TabKind::Sftp(Box::new(SftpEntry {
                host: host.clone(),
                state: SftpState::Connecting,
            })),
        );
        self.start_connect(id, host, false);
    }

    fn fail_tab(&mut self, id: u64, msg: String) {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            match &mut t.kind {
                TabKind::Term(tt) => tt.state = TermState::Closed(msg),
                TabKind::Sftp(s) => s.state = SftpState::Failed(msg),
                _ => {}
            }
        }
    }

    fn start_connect(&mut self, tab_id: u64, host: Host, want_shell: bool) {
        let chain = match self.lib.jump_chain(&host) {
            Ok(c) => c,
            Err(e) => return self.fail_tab(tab_id, e),
        };
        let interactor = Arc::new(UiInteractor {
            tx: self.tx.clone(),
            ctx: self.ctx.clone(),
        });
        let connector = match Connector::new(
            &self.lib,
            interactor,
            self.vpn.clone(),
            self.known_hosts(),
            &host,
        ) {
            Ok(c) => c,
            Err(e) => return self.fail_tab(tab_id, e.to_string()),
        };
        if let Some(TabKind::Term(t)) = self
            .tabs
            .iter_mut()
            .find(|t| t.id == tab_id)
            .map(|t| &mut t.kind)
        {
            t.via = if chain.is_empty() {
                String::new()
            } else {
                format!(
                    "via {}",
                    chain
                        .iter()
                        .map(|h| h.label.as_str())
                        .collect::<Vec<_>>()
                        .join(" → ")
                )
            };
            if connector.vpn_policy.is_some() {
                t.via.push_str(" · VPN-pinned");
            }
        }
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        let (cols, rows) = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .and_then(|t| {
                if let TabKind::Term(t) = &t.kind {
                    Some(t.term.size())
                } else {
                    None
                }
            })
            .unwrap_or((120, 30));
        self.rt.spawn(async move {
            let res: Result<Box<SessionReady>, String> = async {
                let conn = Arc::new(
                    connector
                        .connect(&host, &chain)
                        .await
                        .map_err(|e| e.to_string())?,
                );
                let mut warnings = vec![];
                let mut forwards = vec![];
                for f in &host.forwards {
                    match forward::start(conn.clone(), f.clone()).await {
                        Ok(h) => forwards.push(h),
                        Err(e) => warnings.push(format!(
                            "forward {}:{} failed: {e}",
                            f.bind_host, f.bind_port
                        )),
                    }
                }
                let shell = if want_shell {
                    let mut sh = ssh::open_shell(&conn, &host, cols as u32, rows as u32)
                        .await
                        .map_err(|e| e.to_string())?;
                    let (etx, erx) = channel::<ShellEvent>();
                    let ctx2 = ctx.clone();
                    tokio::spawn(async move {
                        while let Some(ev) = sh.rx.recv().await {
                            let end = matches!(ev, ShellEvent::Exit(_));
                            let _ = etx.send(ev);
                            ctx2.request_repaint();
                            if end {
                                break;
                            }
                        }
                    });
                    Some((sh.tx, erx))
                } else {
                    None
                };
                Ok(Box::new(SessionReady {
                    conn,
                    shell,
                    forwards,
                    warnings,
                }))
            }
            .await;
            let _ = tx.send(UiMsg::Session { tab: tab_id, res });
            ctx.request_repaint();
        });
    }

    fn handle_msgs(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                UiMsg::HostKey(q, r) => self.pending.push_back(Pending::HostKey(q, Some(r))),
                UiMsg::Secret {
                    prompt,
                    echo,
                    reply,
                } => self.pending.push_back(Pending::Secret {
                    prompt,
                    echo,
                    value: String::new(),
                    reply: Some(reply),
                }),
                UiMsg::Toast(s) => self.toast(s),
                UiMsg::Update(r, manual) => match r {
                    Ok(Some(rel)) => self.update = Some(rel),
                    Ok(None) if manual => self.toast("sshield is up to date"),
                    Err(e) if manual => self.toast(format!("Update check failed: {e}")),
                    _ => {}
                },
                UiMsg::InstallStarted(r) => match r {
                    // the installer replaces our exe, so quit and let it relaunch us
                    Ok(()) => std::process::exit(0),
                    Err(e) => {
                        self.installing = false;
                        self.toast(format!("Update failed: {e}"));
                    }
                },
                UiMsg::Unlocked(r) => {
                    self.unlocking = false;
                    match r {
                        Ok(unlocked) => {
                            let (v, lib) = *unlocked;
                            self.vault = Some(v);
                            self.lib = lib;
                            if self.lib.settings.check_updates {
                                self.check_update(false);
                            }
                            self.sync = SyncConfig::load(&self.data_dir);
                            self.sync_conflict = None;
                            if self.sync.enabled() {
                                self.sync_run(SyncMode::Auto);
                            }
                            self.pw.clear();
                            self.pw2.clear();
                            self.applied_font = "\u{0}".into();
                            self.apply_theme();
                        }
                        Err(e) => self.lock_error = e,
                    }
                }
                UiMsg::Session { tab, res } => self.on_session(tab, res),
                UiMsg::Sync(m) => self.on_sync(m),
                UiMsg::ShareStarted(tab, link, res) => match res {
                    Ok(conn) => {
                        if let Some(TabKind::Term(tt)) = self
                            .tabs
                            .iter_mut()
                            .find(|t| t.id == tab)
                            .map(|t| &mut t.kind)
                        {
                            tt.share = Some(ShareHost {
                                link,
                                conn,
                                allow_input: false,
                                guests: 0,
                                last_size: (0, 0),
                                epoch: share::random_u64(),
                                rejected: 0,
                            });
                        }
                        self.share_status.clear();
                    }
                    Err(e) => self.share_status = format!("Could not start sharing: {e}"),
                },
                UiMsg::ShareJoined(res) => match res {
                    Ok(conn) => {
                        let mut term = TermView::new(2000);
                        term.fixed = Some((80, 24));
                        self.new_tab(
                            "Shared".into(),
                            TabKind::Shared(Box::new(SharedTab {
                                term,
                                conn,
                                allow_input: false,
                                closed: None,
                                got_snapshot: false,
                                epoch: None,
                            })),
                        );
                        self.share_status.clear();
                        self.show_join = false;
                    }
                    Err(e) => self.share_status = format!("Could not join: {e}"),
                },
                UiMsg::Agent(turn, ev) => {
                    if turn == self.agent.turn {
                        self.agent_event(ev)
                    }
                }
                UiMsg::AgentDetected(p, v) => {
                    if p == self.agent.provider {
                        self.agent.installed = Some(v);
                    }
                }
                UiMsg::ScheduleDone(id, at, result) => {
                    self.sched_running.retain(|x| *x != id);
                    self.mutate(|l| {
                        if let Some(s) = l.schedules.iter_mut().find(|s| s.id == id) {
                            s.last_run = Some(at);
                            s.last_result = result;
                            match s.next_after(at) {
                                Some(t) => s.run_at = t,
                                None => s.enabled = false,
                            }
                        }
                    });
                }
            }
        }
    }

    fn on_session(&mut self, tab: u64, res: Result<Box<SessionReady>, String>) {
        let log_enabled = self.lib.settings.log_sessions;
        let log_dir = if self.lib.settings.log_dir.trim().is_empty() {
            self.data_dir.join("logs")
        } else {
            PathBuf::from(self.lib.settings.log_dir.trim())
        };
        let (handle, ctx) = (self.rt.clone(), self.ctx.clone());
        let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab) else {
            return;
        };
        match (res, &mut t.kind) {
            (Err(e), TabKind::Term(tt)) => tt.state = TermState::Closed(e),
            (Err(e), TabKind::Sftp(s)) => s.state = SftpState::Failed(e),
            (Ok(r), TabKind::Term(tt)) => {
                tt.banner = r.conn.banner.clone();
                tt.warnings = r.warnings;
                tt.forwards = r.forwards;
                tt.conn = Some(r.conn);
                if let Some((tx, rx)) = r.shell {
                    tt.tx = Some(tx);
                    tt.ev_rx = Some(rx);
                }
                tt.started = Instant::now();
                tt.state = TermState::Ready;
                if log_enabled {
                    let _ = std::fs::create_dir_all(&log_dir);
                    let name: String = tt
                        .host
                        .label
                        .chars()
                        .map(|c| if c.is_alphanumeric() { c } else { '_' })
                        .collect();
                    tt.log =
                        std::fs::File::create(log_dir.join(format!("{name}-{}.log", now()))).ok();
                }
            }
            (Ok(r), TabKind::Sftp(s)) => {
                s.state = SftpState::Ready(Box::new(SftpTab::new(handle, ctx, r.conn)));
            }
            _ => {}
        }
    }

    fn pump_terminals(&mut self) {
        for t in &mut self.tabs {
            if let TabKind::Shared(st) = &mut t.kind {
                while let Ok(ev) = st.conn.rx.try_recv() {
                    match ev {
                        share::Event::Frame(ShareFrame::Snapshot { cols, rows, data }, _) => {
                            st.term.fixed = Some((cols, rows));
                            st.term.feed(b"\x1bc");
                            st.term.parser.set_size(
                                std::num::NonZeroU16::new(rows.max(1)).unwrap(),
                                std::num::NonZeroU16::new(cols.max(1)).unwrap(),
                            );
                            st.term.feed(&data);
                            st.got_snapshot = true;
                        }
                        // Output is only applied when it directly follows the previous host frame.
                        // A gap (dropped/reordered by the relay) discards the view and asks for a
                        // fresh snapshot instead of silently showing a wrong screen.
                        share::Event::Frame(ShareFrame::Output(d), meta) => {
                            if st.got_snapshot && meta.in_order {
                                st.term.feed(&d);
                            } else {
                                st.got_snapshot = false;
                            }
                        }
                        share::Event::Frame(ShareFrame::Allow { allowed, epoch }, _) => {
                            st.allow_input = allowed;
                            st.epoch = Some(epoch);
                        }
                        share::Event::Frame(ShareFrame::End, _) => {
                            st.closed = Some("The host ended the session.".into())
                        }
                        share::Event::Closed(r) if st.closed.is_none() => {
                            st.closed = Some(r);
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if let TabKind::Term(tt) = &mut t.kind {
                let mut closed: Option<String> = None;
                if let Some(rx) = &tt.ev_rx {
                    let mut budget = 512 * 1024usize;
                    while budget > 0 {
                        match rx.try_recv() {
                            Ok(ShellEvent::Output(b)) => {
                                budget = budget.saturating_sub(b.len());
                                tt.term.feed(&b);
                                if let Some(sh) = &tt.share {
                                    let _ = sh.conn.tx.send(ShareFrame::Output(b.clone()));
                                }
                                if let Some(f) = &mut tt.log {
                                    let _ = f.write_all(&b);
                                }
                            }
                            Ok(ShellEvent::Exit(code)) => {
                                closed = Some(match code {
                                    Some(0) | None => "Session closed.".into(),
                                    Some(c) => format!("Session closed (exit status {c})."),
                                });
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    if budget == 0 {
                        self.ctx.request_repaint();
                    }
                }
                // sharing: answer guests, apply allowed input, track viewers
                let mut share_ended: Option<String> = None;
                if let Some(sh) = &mut tt.share {
                    let size = tt.term.size();
                    let snap = |sh: &ShareHost, term: &TermView| {
                        let (cols, rows) = term.size();
                        let _ = sh.conn.tx.send(ShareFrame::Snapshot {
                            cols,
                            rows,
                            data: term.parser.screen().state_formatted().into(),
                        });
                        let _ = sh.conn.tx.send(ShareFrame::Allow {
                            allowed: sh.allow_input,
                            epoch: sh.epoch,
                        });
                    };
                    if size != sh.last_size {
                        sh.last_size = size;
                        snap(sh, &tt.term);
                    }
                    while let Ok(ev) = sh.conn.rx.try_recv() {
                        match ev {
                            share::Event::Frame(ShareFrame::Hello, _) => snap(sh, &tt.term),
                            // Keystrokes are only accepted when input is on, they belong to this
                            // session (epoch) and nothing before them was dropped, replayed or
                            // reordered (in_order). Anything else is ignored.
                            share::Event::Frame(ShareFrame::Input { epoch, data }, meta)
                                if sh.allow_input && epoch == sh.epoch && meta.in_order =>
                            {
                                if let Some(tx) = &tt.tx {
                                    let _ = tx.send(ShellCmd::Input(data));
                                }
                            }
                            share::Event::Rejected(n) => sh.rejected = n,
                            share::Event::Guests(n) => sh.guests = n,
                            share::Event::Closed(r) => share_ended = Some(r),
                            _ => {}
                        }
                    }
                }
                if let Some(r) = share_ended {
                    tt.share = None;
                    self.toasts
                        .push((format!("Sharing stopped: {r}"), Instant::now()));
                }
                if let Some(msg) = closed {
                    if let Some(sh) = tt.share.take() {
                        let _ = sh.conn.tx.send(ShareFrame::End);
                    }
                    tt.state = TermState::Closed(msg);
                    tt.tx = None;
                    tt.ev_rx = None;
                    tt.forwards.clear();
                }
            }
        }
    }

    fn close_tab(&mut self, idx: usize) {
        if idx == 0 || idx >= self.tabs.len() {
            return;
        }
        let t = self.tabs.remove(idx);
        if let TabKind::Term(tt) = t.kind {
            if let Some(sh) = &tt.share {
                let _ = sh.conn.tx.send(ShareFrame::End);
            }
            if let Some(tx) = &tt.tx {
                let _ = tx.send(ShellCmd::Close);
            }
            if let Some(conn) = tt.conn {
                self.rt.spawn(async move { conn.disconnect().await });
            }
        }
        self.active = self.active.min(self.tabs.len() - 1);
        self.maybe_stop_vpn();
    }

    fn maybe_stop_vpn(&self) {
        let any = self
            .tabs
            .iter()
            .any(|t| matches!(&t.kind, TabKind::Term(tt) if tt.conn.is_some()));
        if !any && self.lib.settings.vpn.auto_stop {
            let v = self.vpn.clone();
            self.rt.spawn(async move { v.stop().await });
        }
    }

    fn send_to_active(&mut self, bytes: &[u8]) {
        if let Some(Tab {
            kind: TabKind::Term(tt),
            ..
        }) = self.tabs.get(self.active)
        {
            if let Some(tx) = &tt.tx {
                let _ = tx.send(ShellCmd::Input(bytes.to_vec()));
            }
        }
    }

    fn send_to_all(&mut self, bytes: &[u8]) {
        for t in &self.tabs {
            if let TabKind::Term(tt) = &t.kind {
                if let Some(tx) = &tt.tx {
                    let _ = tx.send(ShellCmd::Input(bytes.to_vec()));
                }
            }
        }
    }

    fn quick_connect(&mut self) {
        let s = self.quick.trim().to_string();
        if s.is_empty() {
            return;
        }
        let (user, rest) = s
            .split_once('@')
            .map(|(u, r)| (u.to_string(), r.to_string()))
            .unwrap_or_else(|| {
                (
                    std::env::var("USER")
                        .or_else(|_| std::env::var("USERNAME"))
                        .unwrap_or_else(|_| "root".into()),
                    s.clone(),
                )
            });
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().unwrap()),
            _ => (rest, 22),
        };
        let mut h = Host::new(&format!("{user}@{host}"), &host, &user);
        h.port = port;
        self.quick.clear();
        self.open_host(h);
    }
}

// ================================================================== UI

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.lib.settings.vpn.auto_stop {
            let v = self.vpn.clone();
            self.rt.block_on(async move { v.stop().await });
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_msgs();
        if self.vault.is_none() {
            self.lock_screen(ui);
            return;
        }
        self.pump_terminals();
        self.run_due_schedules();
        self.shortcuts(&ctx);
        self.top_bar(ui);
        self.status_bar(ui);
        self.agent_panel(ui);
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(c(self.theme.bg)))
            .show(ui, |ui| self.tab_body(ui));
        self.dialogs(&ctx);
        self.toasts
            .retain(|(_, t)| t.elapsed() < Duration::from_secs(5));
        if !self.toasts.is_empty() {
            egui::Area::new(egui::Id::unique("toasts"))
                .anchor(egui::Align2::RIGHT_BOTTOM, [-12.0, -36.0])
                .show(&ctx, |ui| {
                    for (s, _) in &self.toasts {
                        egui::Frame::popup(ui.style()).show(ui, |ui| ui.label(s));
                    }
                });
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        self.save_if_dirty();
    }
}

impl App {
    fn lock_screen(&mut self, ui: &mut egui::Ui) {
        let exists = Vault::exists(&self.vault_path());
        egui::CentralPanel::default().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.22);
                ui.heading(RichText::new("sshield").size(34.0));
                ui.label("A fast, free, native SSH client. Everything is encrypted with your master password.");
                ui.add_space(18.0);
                let mut submit = false;
                ui.scope(|ui| {
                    ui.set_max_width(340.0);
                    let r = ui.add(egui::TextEdit::singleline(&mut self.pw).password(true).hint_text("Master password").desired_width(340.0));
                    if exists {
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.memory(|m| m.focused().is_none()) {
                            r.request_focus();
                        }
                    } else {
                        let r2 = ui.add(egui::TextEdit::singleline(&mut self.pw2).password(true).hint_text("Repeat master password").desired_width(340.0));
                        submit |= r2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        ui.small("Choose a long passphrase. It cannot be recovered - there is no server and no reset.");
                    }
                });
                ui.add_space(8.0);
                let label = if exists { "Unlock" } else { "Create encrypted vault" };
                if ui.add_enabled(!self.unlocking, egui::Button::new(RichText::new(label).size(16.0)).min_size(egui::vec2(200.0, 32.0))).clicked() || (submit && !self.unlocking) {
                    if exists {
                        self.do_unlock(false);
                    } else if self.pw.chars().count() < 8 {
                        self.lock_error = "Use at least 8 characters.".into();
                    } else if self.pw != self.pw2 {
                        self.lock_error = "Passwords do not match.".into();
                    } else {
                        self.do_unlock(true);
                    }
                }
                if self.unlocking {
                    ui.add_space(6.0);
                    ui.spinner();
                }
                if !self.lock_error.is_empty() {
                    ui.add_space(6.0);
                    ui.colored_label(c(self.theme.ansi[1]), &self.lock_error);
                }
                if !exists {
                    ui.add_space(14.0);
                    ui.collapsing("Already use sshield on another device? Download your vault", |ui| {
                        ui.set_max_width(340.0);
                        ui.add(egui::TextEdit::singleline(&mut self.sync_url_in).hint_text("Sync server URL (https://…)").desired_width(340.0));
                        ui.add(egui::TextEdit::singleline(&mut self.sync_acct_in).hint_text("Sync account name").desired_width(340.0));
                        ui.small("Uses the master password typed above. The vault is decrypted only on this device.");
                        let ok = !self.unlocking && !self.pw.is_empty() && !self.sync_url_in.trim().is_empty() && !self.sync_acct_in.trim().is_empty();
                        if ui.add_enabled(ok, egui::Button::new("Download and unlock")).clicked() {
                            self.sync_download_new_device();
                        }
                    });
                }
            });
        });
    }

    fn zoom_font(&mut self, factor: f32) {
        let cur = self.lib.settings.font_size;
        let new = (cur * factor).clamp(8.0, 40.0);
        // round to half points so repeated wheel ticks feel like discrete steps
        let new = if (factor - 1.0).abs() < 0.2 && (new - cur).abs() < 0.5 {
            cur + (factor - 1.0).signum() * 0.5
        } else {
            new
        };
        let new = ((new * 2.0).round() / 2.0).clamp(8.0, 40.0);
        if new != cur {
            self.mutate(|l| l.settings.font_size = new);
        }
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        use egui::{Key, KeyboardShortcut, Modifiers};
        let k = |m: Modifiers, key: Key| KeyboardShortcut::new(m, key);
        if ctx.input_mut(|i| i.consume_shortcut(&k(Modifiers::COMMAND | Modifiers::SHIFT, Key::A)))
        {
            self.show_agent = !self.show_agent;
            self.agent.focus_input = self.show_agent;
        }
        // Switch tabs: Ctrl+Tab / Ctrl+Shift+Tab (also Ctrl+PageDown / Ctrl+PageUp)
        let n = self.tabs.len();
        if n > 1 {
            let next = ctx.input_mut(|i| {
                i.consume_shortcut(&k(Modifiers::CTRL, Key::Tab))
                    | i.consume_shortcut(&k(Modifiers::CTRL, Key::PageDown))
            });
            let prev = ctx.input_mut(|i| {
                i.consume_shortcut(&k(Modifiers::CTRL | Modifiers::SHIFT, Key::Tab))
                    | i.consume_shortcut(&k(Modifiers::CTRL, Key::PageUp))
            });
            if next {
                self.active = (self.active + 1) % n;
            } else if prev {
                self.active = (self.active + n - 1) % n;
            }
        }
        // Font zoom: Ctrl + / Ctrl - / Ctrl 0 (like Termius)
        for m in [Modifiers::COMMAND, Modifiers::COMMAND | Modifiers::SHIFT] {
            if ctx.input_mut(|i| {
                i.consume_shortcut(&k(m, Key::Equals)) | i.consume_shortcut(&k(m, Key::Plus))
            }) {
                self.zoom_font(1.1);
            }
            if ctx.input_mut(|i| i.consume_shortcut(&k(m, Key::Minus))) {
                self.zoom_font(1.0 / 1.1);
            }
        }
        if ctx.input_mut(|i| i.consume_shortcut(&k(Modifiers::COMMAND, Key::Num0))) {
            self.mutate(|l| l.settings.font_size = 14.0);
        }
        if ctx.input_mut(|i| i.consume_shortcut(&k(Modifiers::COMMAND, Key::K))) {
            self.palette = Some(String::new());
        }
        if ctx.input_mut(|i| i.consume_shortcut(&k(Modifiers::COMMAND | Modifiers::SHIFT, Key::W)))
        {
            let a = self.active;
            self.close_tab(a);
        }
        for (n, key) in [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
            Key::Num9,
        ]
        .into_iter()
        .enumerate()
        {
            if ctx.input_mut(|i| i.consume_shortcut(&k(Modifiers::ALT, key))) && n < self.tabs.len()
            {
                self.active = n;
            }
        }
    }

    fn vpn_chip(&mut self, ui: &mut egui::Ui) {
        let p = &self.lib.settings.vpn;
        if !p.enabled {
            ui.label(RichText::new("VPN off").weak()).on_hover_text(
                "SSH traffic is not forced through a VPN. Enable in Settings → VPN.",
            );
            return;
        }
        if self.vpn_status.0.elapsed() > Duration::from_secs(2) {
            let up = vpn::expected_interface(p).map(|i| vpn::find_interface(&i).is_some());
            self.vpn_status = (Instant::now(), up);
        }
        ui.ctx().request_repaint_after(Duration::from_secs(2));
        let iface = vpn::expected_interface(p).unwrap_or_else(|| "?".into());
        match self.vpn_status.1 {
            Some(true) => ui.label(RichText::new(format!("VPN {iface} ●")).color(c(self.theme.ansi[2]))).on_hover_text("Tunnel is up. SSH is pinned to this interface and blocked otherwise."),
            _ => ui.label(RichText::new(format!("VPN {iface} ○")).color(c(self.theme.ansi[1]))).on_hover_text(if p.auto_start {
                "Tunnel is down. It will be started on connect; SSH never falls back to a direct connection."
            } else {
                "Tunnel is down. SSH connections are BLOCKED until it is up."
            }),
        };
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("tabs")
            .frame(
                egui::Frame::NONE
                    .fill(c(self.theme.bg))
                    .inner_margin(egui::Margin::symmetric(8, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let mut close: Option<usize> = None;
                    let mut activate: Option<usize> = None;
                    for (i, t) in self.tabs.iter().enumerate() {
                        let sel = i == self.active;
                        let dot = match &t.kind {
                            TabKind::Term(tt) => match tt.state {
                                TermState::Ready => "● ",
                                TermState::Connecting => "◌ ",
                                TermState::Closed(_) => "○ ",
                            },
                            TabKind::Home => "⌂ ",
                            _ => "",
                        };
                        let accent = c(self.lib.settings.accent);
                        let txt = RichText::new(format!("{dot}{}", t.title)).color(if sel {
                            c(self.theme.fg)
                        } else {
                            c(self.theme.fg).gamma_multiply(0.6)
                        });
                        let r = ui.add(
                            egui::Button::new(txt)
                                .selected(sel)
                                .min_size(egui::vec2(0.0, 26.0))
                                .corner_radius(egui::CornerRadius::same(8))
                                .fill(if sel {
                                    c(self.theme.selection).gamma_multiply(0.7)
                                } else {
                                    egui::Color32::TRANSPARENT
                                }),
                        );
                        if sel {
                            let y = r.rect.bottom() + 2.0;
                            ui.painter().line_segment(
                                [
                                    egui::pos2(r.rect.left() + 6.0, y),
                                    egui::pos2(r.rect.right() - 6.0, y),
                                ],
                                egui::Stroke::new(2.0, accent),
                            );
                        }
                        if r.clicked() {
                            activate = Some(i);
                        }
                        if r.middle_clicked() {
                            close = Some(i);
                        }
                        if i > 0 && ui.small_button("×").clicked() {
                            close = Some(i);
                        }
                        ui.add_space(4.0);
                    }
                    if let Some(i) = activate {
                        self.active = i;
                    }
                    if let Some(i) = close {
                        self.close_tab(i);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Lock").on_hover_text("Lock vault").clicked() {
                            self.lock();
                        }
                        if ui.button("Settings").clicked() {
                            self.show_settings = !self.show_settings;
                        }
                        if ui
                            .button("Agent")
                            .on_hover_text("Chat with your local Claude Code / Codex CLI")
                            .clicked()
                        {
                            self.show_agent = !self.show_agent;
                        }
                        if ui.button("Schedules").clicked() {
                            self.show_schedules = !self.show_schedules;
                        }
                        if ui.button("{ } Snippets").clicked() {
                            self.show_snippets = !self.show_snippets;
                        }
                        if ui
                            .button("Connect (Ctrl+K)")
                            .on_hover_text("Jump to a saved host")
                            .clicked()
                        {
                            self.palette = Some(String::new());
                        }
                        let terms = self
                            .tabs
                            .iter()
                            .filter(|t| matches!(&t.kind, TabKind::Term(tt) if tt.tx.is_some()))
                            .count();
                        if terms > 1 {
                            ui.toggle_value(&mut self.broadcast, "Broadcast")
                                .on_hover_text("Type once, send to ALL open terminals");
                        } else {
                            self.broadcast = false;
                        }
                        self.vpn_chip(ui);
                    });
                });
            });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status")
            .frame(
                egui::Frame::NONE
                    .fill(c(self.theme.bg))
                    .inner_margin(egui::Margin::symmetric(10, 3)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    match self.tabs.get(self.active).map(|t| &t.kind) {
                        Some(TabKind::Term(tt)) => {
                            let (cols, rows) = tt.term.size();
                            ui.small(format!(
                                "{}@{}:{}",
                                tt.host.username, tt.host.hostname, tt.host.port
                            ));
                            if !tt.via.is_empty() {
                                ui.small(&tt.via);
                            }
                            if !tt.forwards.is_empty() {
                                ui.small(format!("{} forwards", tt.forwards.len()));
                            }
                            ui.small(format!("{cols}×{rows}"));
                            if matches!(tt.state, TermState::Ready) {
                                ui.small(format!("up {}", fmt_dur(tt.started.elapsed())));
                            }
                        }
                        _ => {
                            ui.small(format!(
                                "{} hosts · {} keys · {} snippets",
                                self.lib.hosts.len(),
                                self.lib.identities.len(),
                                self.lib.snippets.len()
                            ));
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.small("vault encrypted · XChaCha20-Poly1305 + Argon2id");
                        if let Some(rel) = self.update.clone() {
                            let label = if self.installing {
                                "Updating…".to_string()
                            } else if cfg!(windows) && rel.installer_url.is_some() {
                                format!("Install v{} and restart", rel.version)
                            } else {
                                format!("Download v{}", rel.version)
                            };
                            if ui
                                .add_enabled(
                                    !self.installing,
                                    egui::Button::small(egui::Button::new(label)),
                                )
                                .clicked()
                            {
                                self.install_update();
                            }
                        }
                    });
                });
            });
    }

    fn tab_body(&mut self, ui: &mut egui::Ui) {
        if self.active >= self.tabs.len() {
            self.active = 0;
        }
        let active = self.active;
        let kind_tag = match &self.tabs[active].kind {
            TabKind::Home => 0,
            TabKind::Term(_) => 1,
            TabKind::Sftp(_) => 2,
            TabKind::Shared(_) => 3,
        };
        match kind_tag {
            0 => self.home_shell(ui),
            1 => self.terminal_body(ui, active),
            3 => self.shared_body(ui, active),
            _ => {
                let theme = self.theme.clone();
                let mut reopen: Option<Host> = None;
                if let TabKind::Sftp(s) = &mut self.tabs[active].kind {
                    egui::Frame::NONE
                        .inner_margin(10.0)
                        .show(ui, |ui| match &mut s.state {
                            SftpState::Connecting => {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(format!("Connecting to {}…", s.host.label));
                                });
                            }
                            SftpState::Failed(e) => {
                                ui.colored_label(c(theme.ansi[1]), e.as_str());
                                if ui.button("Retry").clicked() {
                                    reopen = Some(s.host.clone());
                                }
                            }
                            SftpState::Ready(t) => t.ui(ui, &theme),
                        });
                }
                if let Some(h) = reopen {
                    self.close_tab(active);
                    self.open_sftp(h);
                }
            }
        }
    }

    fn terminal_body(&mut self, ui: &mut egui::Ui, idx: usize) {
        let theme_name = if let TabKind::Term(tt) = &self.tabs[idx].kind {
            tt.host.theme.clone()
        } else {
            None
        };
        let theme = theme_name
            .map(|n| theme::find(&n))
            .unwrap_or_else(|| self.theme.clone());
        let settings = self.lib.settings.clone();
        let broadcast = self.broadcast;
        let mut reconnect = false;
        let mut open_sftp: Option<Arc<Connection>> = None;
        let mut submitted: Option<String> = None;
        let mut input_out: Vec<u8> = vec![];
        let mut sftp_host: Option<Host> = None;
        let mut stop_fwd: Option<usize> = None;
        let mut share_dialog = false;
        let mut ask_selection: Option<String> = None;
        let mut mobile_bytes: Vec<u8> = vec![];
        let mobile = cfg!(target_os = "android");
        let (mut compose, mut ctrl_armed) = (std::mem::take(&mut self.compose), self.ctrl_armed);
        let mut zoom = 1.0f32;
        {
            let TabKind::Term(tt) = &mut self.tabs[idx].kind else {
                return;
            };
            match &tt.state {
                TermState::Connecting => {
                    ui.vertical_centered(|ui| {
                        ui.add_space(ui.available_height() * 0.35);
                        ui.spinner();
                        ui.label(format!("Connecting to {} {}", tt.host.label, tt.via));
                    });
                }
                TermState::Closed(msg) => {
                    let msg = msg.clone();
                    // keep scrollback visible above the message
                    egui::Panel::bottom("closed_bar").show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.colored_label(c(theme.ansi[3]), &msg);
                            if ui.button("Reconnect").clicked() {
                                reconnect = true;
                            }
                        });
                    });
                    tt.term.show(ui, &theme, &settings, false);
                }
                TermState::Ready => {
                    egui::Panel::top("term_bar")
                        .frame(
                            egui::Frame::NONE
                                .fill(c(theme.bg))
                                .inner_margin(egui::Margin::symmetric(8, 2)),
                        )
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if ui
                                    .small_button("SFTP")
                                    .on_hover_text("Open file browser on this connection")
                                    .clicked()
                                {
                                    open_sftp = tt.conn.clone();
                                    sftp_host = Some(tt.host.clone());
                                }
                                if let Some(sh) = &tt.share {
                                ui.colored_label(c(theme.ansi[1]), format!("● SHARING · {} viewer(s){}{}", sh.guests, if sh.allow_input { " · input ON" } else { "" }, if sh.rejected > 0 { format!(" · ⚠ {} replayed frame(s) blocked", sh.rejected) } else { String::new() }));
                            }
                            if ui.small_button(if tt.share.is_some() { "Sharing…" } else { "Share" }).on_hover_text("Let another sshield user watch (and, if you allow, type in) this terminal").clicked() {
                                share_dialog = true;
                            }
                            if ui.small_button("Clear").clicked() {
                                    tt.term.feed(b"\x1b[2J\x1b[3J\x1b[H");
                                }
                                for (i, f) in tt.forwards.iter().enumerate() {
                                    let label = match f.spec.kind {
                                        ForwardKind::Local => format!(
                                            "L {}→{}:{}",
                                            f.bound_port, f.spec.dest_host, f.spec.dest_port
                                        ),
                                        ForwardKind::Remote => format!(
                                            "R {}→{}:{}",
                                            f.bound_port, f.spec.dest_host, f.spec.dest_port
                                        ),
                                        ForwardKind::Dynamic => format!("SOCKS5 :{}", f.bound_port),
                                    };
                                    let n =
                                        f.connections.load(std::sync::atomic::Ordering::Relaxed);
                                    if ui
                                        .small_button(format!("{label} ({n}) ✕"))
                                        .on_hover_text("Click to stop this forward")
                                        .clicked()
                                    {
                                        stop_fwd = Some(i);
                                    }
                                }
                                for w in &tt.warnings {
                                    ui.colored_label(c(theme.ansi[3]), w);
                                }
                            });
                        });
                    if mobile {
                        egui::Panel::bottom("mobile_keys").show(ui, |ui| {
                            mobile_keys_bar(ui, &mut compose, &mut ctrl_armed, &mut mobile_bytes);
                        });
                    }
                    let mut out = tt.term.show(ui, &theme, &settings, true);
                    out.input.append(&mut mobile_bytes);
                    if let Some(sel) = out.ask_agent.take() {
                        ask_selection = Some(sel);
                    }
                    zoom = out.zoom;
                    if let Some(l) = out.submitted {
                        submitted = Some(l);
                    }
                    if let Some((cols, rows)) = out.resize {
                        if let Some(tx) = &tt.tx {
                            let _ = tx.send(ShellCmd::Resize {
                                cols: cols as u32,
                                rows: rows as u32,
                            });
                        }
                    }
                    input_out = out.input;
                    tt.term.update_suggestion(&self.lib);
                    if broadcast && !input_out.is_empty() {
                        // sent to everyone below
                    } else if !input_out.is_empty() {
                        if let Some(tx) = &tt.tx {
                            let _ = tx.send(ShellCmd::Input(std::mem::take(&mut input_out)));
                        }
                    }
                }
            }
            if let Some(i) = stop_fwd {
                tt.forwards.remove(i);
            }
        }
        if broadcast && !input_out.is_empty() {
            self.send_to_all(&input_out);
        }
        if let Some(sel) = ask_selection {
            self.agent.selection = Some(sel);
            self.show_agent = true;
            self.agent.focus_input = true;
            if self.agent.input.trim().is_empty() {
                self.agent.input = "Explain this and tell me what to do.".into();
            }
        }
        self.compose = compose;
        self.ctrl_armed = ctrl_armed;
        if share_dialog {
            self.share_dialog = Some(self.tabs[idx].id);
            if self.share_server_in.is_empty() {
                self.share_server_in = self.sync.url.clone();
            }
        }
        if (zoom - 1.0).abs() > f32::EPSILON {
            self.zoom_font(zoom);
        }
        if let Some(l) = submitted {
            self.mutate(|lib| lib.push_history(&l));
        }
        if let (Some(conn), Some(host)) = (open_sftp, sftp_host) {
            let title = format!("SFTP · {}", host.label);
            let t = SftpTab::new(self.rt.clone(), self.ctx.clone(), conn);
            self.new_tab(
                title,
                TabKind::Sftp(Box::new(SftpEntry {
                    host,
                    state: SftpState::Ready(Box::new(t)),
                })),
            );
        }
        if reconnect {
            let id = self.tabs[idx].id;
            let host = if let TabKind::Term(tt) = &mut self.tabs[idx].kind {
                tt.state = TermState::Connecting;
                tt.host.clone()
            } else {
                return;
            };
            self.start_connect(id, host, true);
        }
    }

    // ------------------------------------------------------------- home

    /// Fire due schedules (needs the app open and unlocked). Output is stored, truncated.
    fn run_due_schedules(&mut self) {
        let t = now();
        let due: Vec<Schedule> = self
            .lib
            .schedules
            .iter()
            .filter(|s| s.enabled && s.run_at <= t && !self.sched_running.contains(&s.id))
            .cloned()
            .collect();
        for s in due {
            let Some(host) = self.lib.hosts.iter().find(|h| h.id == s.host_id).cloned() else {
                let id = s.id.clone();
                let _ = self
                    .tx
                    .send(UiMsg::ScheduleDone(id, t, "host no longer exists".into()));
                continue;
            };
            let chain = match self.lib.jump_chain(&host) {
                Ok(c) => c,
                Err(e) => {
                    let _ = self.tx.send(UiMsg::ScheduleDone(s.id.clone(), t, e));
                    continue;
                }
            };
            let interactor = Arc::new(UiInteractor {
                tx: self.tx.clone(),
                ctx: self.ctx.clone(),
            });
            let connector = match Connector::new(
                &self.lib,
                interactor,
                self.vpn.clone(),
                self.known_hosts(),
                &host,
            ) {
                Ok(c) => c,
                Err(e) => {
                    let _ = self
                        .tx
                        .send(UiMsg::ScheduleDone(s.id.clone(), t, e.to_string()));
                    continue;
                }
            };
            self.sched_running.push(s.id.clone());
            let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
            self.rt.spawn(async move {
                let res = async {
                    let conn = connector
                        .connect(&host, &chain)
                        .await
                        .map_err(|e| e.to_string())?;
                    let out = ssh::exec(&conn, &s.command)
                        .await
                        .map_err(|e| e.to_string())?;
                    conn.disconnect().await;
                    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                    text.push_str(&String::from_utf8_lossy(&out.stderr));
                    let text: String = text.chars().take(2000).collect();
                    Ok::<_, String>(format!(
                        "exit {}\n{}",
                        out.code.map(|c| c.to_string()).unwrap_or("?".into()),
                        text
                    ))
                }
                .await;
                let _ = tx.send(UiMsg::ScheduleDone(
                    s.id,
                    now(),
                    res.unwrap_or_else(|e| format!("failed: {e}")),
                ));
                ctx.request_repaint();
            });
        }
        self.ctx.request_repaint_after(Duration::from_secs(15));
    }

    /// Last lines of the active terminal's screen, for agent context.
    fn agent_screen_context(&self) -> Option<String> {
        let text = self.active_screen_text()?;
        let lines: Vec<&str> = text.lines().map(|l| l.trim_end()).collect();
        let end = lines
            .iter()
            .rposition(|l| !l.is_empty())
            .map(|i| i + 1)
            .unwrap_or(0);
        let start = end.saturating_sub(60);
        let out = lines[start..end].join("\n");
        (!out.trim().is_empty()).then_some(out)
    }

    fn agent_event(&mut self, ev: agent::Event) {
        match ev {
            agent::Event::Session(id) => self.agent.session = Some(id),
            agent::Event::Text(t) => match self.agent.msgs.last_mut() {
                Some(m) if !m.user && !m.error => m.text.push_str(&t),
                _ => self.agent.msgs.push(ChatMsg {
                    user: false,
                    error: false,
                    text: t,
                    note: String::new(),
                }),
            },
            agent::Event::Done { error } => {
                self.agent.running = None;
                if let Some(e) = error {
                    if e == "Stopped" {
                        if let Some(m) = self.agent.msgs.last_mut().filter(|m| !m.user) {
                            m.text.push_str("\n\n*(stopped)*");
                        }
                    } else {
                        self.agent.msgs.push(ChatMsg {
                            user: false,
                            error: true,
                            text: e,
                            note: String::new(),
                        });
                    }
                }
            }
        }
    }

    /// `attach_screen`: also send the visible terminal screen with this one message.
    fn agent_send(&mut self, text: String, attach_screen: bool) {
        let text = text.trim().to_string();
        if text.is_empty() || self.agent.running.is_some() {
            return;
        }
        let mut note = vec![];
        let mut prompt = String::new();
        let host = match self.tabs.get(self.active).map(|t| &t.kind) {
            Some(TabKind::Term(tt)) => Some(tt.host.label.clone()),
            _ => None,
        };
        if let Some(sel) = self.agent.selection.take() {
            let sel = agent::cap_context(&sel, agent::MAX_CONTEXT_CHARS);
            prompt.push_str(&format!(
                "Selected text from the terminal:\n```\n{sel}\n```\n\n"
            ));
            note.push(format!("selection ({} chars)", sel.chars().count()));
        }
        if attach_screen || self.agent.ctx_screen {
            if let Some(scr) = self.agent_screen_context() {
                let scr = agent::cap_context(&scr, agent::MAX_CONTEXT_CHARS);
                let lines = scr.lines().count();
                prompt.push_str(&format!(
                    "Current terminal screen{}:\n```\n{scr}\n```\n\n",
                    host.as_deref()
                        .map(|h| format!(" ({})", agent::safe_label(h)))
                        .unwrap_or_default()
                ));
                note.push(format!("terminal screen ({lines} lines)"));
            }
        }
        prompt.push_str(&text);
        self.agent.msgs.push(ChatMsg {
            user: true,
            error: false,
            text,
            note: if note.is_empty() {
                String::new()
            } else {
                format!(
                    "Sent to {}: {}",
                    self.agent.provider.name(),
                    note.join(" + ")
                )
            },
        });
        self.agent.turn += 1;
        let (turn_id, tx, ctx) = (self.agent.turn, self.tx.clone(), self.ctx.clone());
        let t = agent::Turn {
            provider: self.agent.provider,
            prompt,
            host,
            session: self.agent.session.clone(),
        };
        match agent::spawn(t, move |ev| {
            let _ = tx.send(UiMsg::Agent(turn_id, ev));
            ctx.request_repaint();
        }) {
            Ok(run) => self.agent.running = Some(run),
            Err(e) => self.agent.msgs.push(ChatMsg {
                user: false,
                error: true,
                text: e,
                note: String::new(),
            }),
        }
    }

    /// Put a command from the agent into the active terminal (optionally pressing Enter).
    fn agent_to_terminal(&mut self, code: &str, run: bool) {
        let (ready, bracketed) = match self.tabs.get(self.active).map(|t| &t.kind) {
            Some(TabKind::Term(tt)) if tt.tx.is_some() => {
                (true, tt.term.parser.screen().bracketed_paste())
            }
            _ => (false, false),
        };
        if !ready {
            self.toast("Open a connected terminal tab first");
            return;
        }
        // Never trust model output with a PTY: strip control bytes (ESC sequences, an embedded
        // bracketed-paste terminator, ^C...) so what runs is exactly the text shown in the block.
        let code = agent::sanitize_for_terminal(code);
        let code = code.trim_end();
        if code.is_empty() {
            self.toast("Nothing to insert");
            return;
        }
        let multi = code.contains('\n');
        let mut bytes = vec![];
        if multi && bracketed {
            bytes.extend_from_slice(b"\x1b[200~");
            bytes.extend_from_slice(code.as_bytes());
            bytes.extend_from_slice(b"\x1b[201~");
        } else if multi && !run {
            self.toast("That's several lines: use Run, or Copy and paste it");
            return;
        } else {
            bytes.extend_from_slice(code.replace('\n', "\r").as_bytes());
        }
        if run {
            bytes.push(b'\r');
        }
        self.send_to_active(&bytes);
    }

    fn agent_panel(&mut self, ui: &mut egui::Ui) {
        if !self.show_agent {
            return;
        }
        if !self.agent.detect_started && !cfg!(target_os = "android") {
            self.agent.detect_started = true;
            self.agent.installed = None;
            let (p, tx, ctx) = (self.agent.provider, self.tx.clone(), self.ctx.clone());
            self.rt.spawn_blocking(move || {
                let _ = tx.send(UiMsg::AgentDetected(p, agent::detect(p)));
                ctx.request_repaint();
            });
        }
        let theme = self.theme.clone();
        let accent = c(self.lib.settings.accent);
        let mut close = false;
        let mut new_chat = false;
        // (text, attach the terminal screen to this message)
        let mut send: Option<(String, bool)> = None;
        let mut stop = false;
        let mut to_term: Vec<(String, bool)> = vec![];
        let mut switch_to: Option<agent::Provider> = None;
        let mut recheck = false;
        egui::Panel::right("agent_panel")
            .resizable(true)
            .default_size(400.0)
            .size_range(300.0..=900.0)
            .frame(egui::Frame::NONE.fill(c(theme.bg)).inner_margin(egui::Margin::symmetric(10, 8)))
            .show(ui, |ui| {
                // ---- header
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Agent").strong().size(16.0));
                    egui::ComboBox::from_id_salt("agent_provider").selected_text(self.agent.provider.name()).show_ui(ui, |ui| {
                        for p in [agent::Provider::Claude, agent::Provider::Codex] {
                            if ui.selectable_label(self.agent.provider == p, p.name()).clicked() {
                                switch_to = Some(p);
                            }
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("✕").on_hover_text("Close (Ctrl+Shift+A)").clicked() {
                            close = true;
                        }
                        if ui.small_button("New chat").clicked() {
                            new_chat = true;
                        }
                    });
                });
                if cfg!(target_os = "android") {
                    ui.add_space(8.0);
                    ui.label("The agent needs the Claude Code or Codex command-line tool, which is not available on Android.");
                    return;
                }
                match &self.agent.installed {
                    None => {
                        ui.small("Checking for the command-line tool…");
                    }
                    Some(None) => {
                        ui.colored_label(c(theme.ansi[1]), format!("`{}` was not found on this PC.", self.agent.provider.bin()));
                        ui.small(self.agent.provider.install_hint());
                        if ui.small_button("Check again").clicked() {
                            recheck = true;
                        }
                    }
                    Some(Some(v)) => {
                        ui.small(format!("{} · uses your own login · tools off (advice only)", v));
                    }
                }
                let usable = matches!(self.agent.installed, Some(Some(_)));
                // ---- context + quick actions
                ui.horizontal_wrapped(|ui| {
                    let in_term = matches!(self.tabs.get(self.active).map(|t| &t.kind), Some(TabKind::Term(_)));
                    ui.add_enabled(in_term, egui::Checkbox::new(&mut self.agent.ctx_screen, "Attach terminal screen to every message"))
                        .on_hover_text("Off by default: anything visible in the terminal (including secrets) would be sent to the AI provider with each message.");
                    if let Some(sel) = self.agent.selection.clone() {
                        if ui.small_button(format!("Selection ({} chars) ✕", sel.chars().count())).clicked() {
                            self.agent.selection = None;
                        }
                    }
                });
                ui.label(RichText::new(format!("Text you attach is sent to {} through its CLI. The buttons below attach the current screen once.", self.agent.provider.name())).small().weak());
                if usable && self.agent.running.is_none() {
                    ui.horizontal_wrapped(|ui| {
                        for (label, q) in [
                            ("Explain screen", "Explain what is on my terminal screen in plain words."),
                            ("What went wrong?", "Something failed in my terminal. What went wrong and how do I fix it?"),
                            ("Next command?", "Based on my terminal, what command should I run next?"),
                        ] {
                            if ui.small_button(label).on_hover_text("Sends the visible terminal screen with this question").clicked() {
                                send = Some((q.to_string(), true));
                            }
                        }
                    });
                }
                ui.separator();
                // ---- input at the bottom, transcript fills the rest
                egui::Panel::bottom("agent_input_panel").frame(egui::Frame::NONE).show_separator_line(false).show(ui, |ui| {
                    let id = ui.make_persistent_id("agent_input");
                    let had_focus = ui.memory(|m| m.has_focus(id));
                    // Enter sends; Shift+Enter (and Enter while the agent is still answering) is left
                    // to the text box so it inserts a new line. The check uses each key event's own
                    // modifiers: the frame-level modifier state can already say "Shift released".
                    let busy = self.agent.running.is_some();
                    let enter = had_focus
                        && usable
                        && !busy
                        && ui.input_mut(|i| take_plain_enter(&mut i.events));
                    let te = ui.add(
                        egui::TextEdit::multiline(&mut self.agent.input)
                            .id(id)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .hint_text("Ask about this terminal…  Enter sends, Shift+Enter adds a line"),
                    );
                    if self.agent.focus_input {
                        te.request_focus();
                        self.agent.focus_input = false;
                    }
                    if enter && !self.agent.input.trim().is_empty() {
                        send = Some((std::mem::take(&mut self.agent.input), false));
                        te.request_focus();
                    }
                    ui.horizontal(|ui| {
                        if self.agent.running.is_some() {
                            if ui.button("Stop").clicked() {
                                stop = true;
                            }
                            ui.spinner();
                        } else if ui.add_enabled(usable && !self.agent.input.trim().is_empty(), egui::Button::new("Send")).clicked() {
                            send = Some((std::mem::take(&mut self.agent.input), false));
                        }
                    });
                });
                ui.add_space(4.0);
                    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                        if self.agent.msgs.is_empty() {
                            ui.add_space(12.0);
                            ui.label(RichText::new("Ask anything about what you're doing on the server.").weak());
                            ui.label(RichText::new("Nothing from your terminal is shared unless you attach it: use the buttons above, tick the box, or select text and right-click → Ask agent.").weak().small());
                        }
                        let last = self.agent.msgs.len().saturating_sub(1);
                        for (i, m) in self.agent.msgs.iter().enumerate() {
                            if m.user {
                                egui::Frame::new().fill(c(theme.selection).gamma_multiply(0.6)).corner_radius(8).inner_margin(8.0).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.add(egui::Label::new(&m.text).selectable(true));
                                    if !m.note.is_empty() {
                                        ui.label(RichText::new(&m.note).small().weak());
                                    }
                                });
                            } else if m.error {
                                ui.colored_label(c(theme.ansi[1]), format!("⚠ {}", m.text));
                            } else {
                                let streaming = self.agent.running.is_some() && i == last;
                                let blocks = agent::parse_blocks(&m.text);
                                for (bi, b) in blocks.iter().enumerate() {
                                    match b {
                                        agent::Block::Text(t) => render_markdown(ui, t, &theme, accent),
                                        agent::Block::Code { lang, code } => {
                                            egui::Frame::new().fill(mix_dark(&theme)).stroke(egui::Stroke::new(1.0, c(theme.selection))).corner_radius(6).inner_margin(8.0).show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                if !lang.is_empty() {
                                                    ui.label(RichText::new(lang).small().weak());
                                                }
                                                ui.add(egui::Label::new(RichText::new(code).monospace()).selectable(true));
                                                if !streaming || bi + 1 < blocks.len() {
                                                    ui.horizontal(|ui| {
                                                        if ui.small_button("Insert").on_hover_text("Type it at the prompt without pressing Enter").clicked() {
                                                            to_term.push((code.clone(), false));
                                                        }
                                                        if ui.small_button("Run").on_hover_text("Type it and press Enter in the active terminal").clicked() {
                                                            to_term.push((code.clone(), true));
                                                        }
                                                        if ui.small_button("Copy").clicked() {
                                                            ui.ctx().copy_text(code.clone());
                                                        }
                                                    });
                                                }
                                            });
                                        }
                                    }
                                    ui.add_space(4.0);
                                }
                            }
                            ui.add_space(6.0);
                        }
                        if self.agent.running.is_some() && self.agent.msgs.last().map(|m| m.user).unwrap_or(true) {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new("thinking…").weak());
                            });
                        }
                    });
            });
        if let Some(p) = switch_to {
            if p != self.agent.provider {
                // A run from the old provider must not leak into the new one: stop it, and bump
                // the turn so any events still in flight (its session id, late text) are dropped.
                if let Some(r) = self.agent.running.take() {
                    r.stop();
                }
                self.agent.turn += 1;
                self.agent.msgs.clear();
                self.agent.provider = p;
                self.agent.session = None;
                self.agent.detect_started = false;
                self.agent.installed = None;
            }
        }
        if recheck {
            self.agent.detect_started = false;
        }
        if stop {
            if let Some(r) = &self.agent.running {
                r.stop();
            }
        }
        if new_chat {
            if let Some(r) = self.agent.running.take() {
                r.stop();
            }
            self.agent.turn += 1;
            self.agent.msgs.clear();
            self.agent.session = None;
        }
        for (code, run) in to_term {
            self.agent_to_terminal(&code, run);
        }
        if let Some((t, attach_screen)) = send {
            self.agent_send(t, attach_screen);
        }
        if close {
            self.show_agent = false;
        }
    }

    /// Text currently on the active terminal's screen (for agent context).
    fn active_screen_text(&self) -> Option<String> {
        match self.tabs.get(self.active).map(|t| &t.kind) {
            Some(TabKind::Term(tt)) => Some(tt.term.parser.screen().contents()),
            _ => None,
        }
    }

    fn shared_body(&mut self, ui: &mut egui::Ui, idx: usize) {
        let theme = self.theme.clone();
        let settings = self.lib.settings.clone();
        let TabKind::Shared(st) = &mut self.tabs[idx].kind else {
            return;
        };
        egui::Panel::top("shared_bar")
            .frame(
                egui::Frame::NONE
                    .fill(c(theme.bg))
                    .inner_margin(egui::Margin::symmetric(8, 2)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| match &st.closed {
                    Some(msg) => {
                        ui.colored_label(c(theme.ansi[3]), msg);
                    }
                    None => {
                        ui.colored_label(c(theme.ansi[2]), "● Live shared session");
                        ui.label(if st.allow_input {
                            "You can type (host allowed input)"
                        } else {
                            "View only - the host has not allowed input"
                        });
                    }
                });
            });
        let out = st.term.show(ui, &theme, &settings, true);
        if let (true, None, Some(epoch), false) =
            (st.allow_input, &st.closed, st.epoch, out.input.is_empty())
        {
            let _ = st.conn.tx.send(ShareFrame::Input {
                epoch,
                data: out.input,
            });
        }
        if !st.got_snapshot && st.closed.is_none() {
            // ask the host for the screen until it arrives (cheap; throttled by repaint)
            if (ui.input(|i| i.time) * 2.0) as i64 % 2 == 0 {
                let _ = st.conn.tx.send(ShareFrame::Hello);
            }
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }
    }

    fn share_windows(&mut self, ctx: &egui::Context) {
        // ---- host: start / manage sharing
        if let Some(tab_id) = self.share_dialog {
            let mut open = true;
            let mut start = false;
            let mut stop = false;
            let mut allow: Option<bool> = None;
            let info = self
                .tabs
                .iter()
                .find(|t| t.id == tab_id)
                .and_then(|t| match &t.kind {
                    TabKind::Term(tt) => Some(
                        tt.share
                            .as_ref()
                            .map(|s| (s.link.to_link(), s.guests, s.allow_input)),
                    ),
                    _ => None,
                });
            egui::Window::new("Share this terminal").open(&mut open).default_width(480.0).show(ctx, |ui| {
                match &info {
                    Some(Some((link, guests, allow_input))) => {
                        ui.label("Send this link to the other person (they paste it under Join). Anyone who has it can watch, so share it privately.");
                        let mut l = link.clone();
                        ui.add(egui::TextEdit::singleline(&mut l).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                        if ui.button("Copy link").clicked() {
                            ctx.copy_text(link.clone());
                        }
                        ui.label(format!("{guests} viewer(s) connected"));
                        let mut a = *allow_input;
                        if ui.checkbox(&mut a, "Allow viewers to type (they act as you on this server)").changed() {
                            allow = Some(a);
                        }
                        if ui.button("Stop sharing").clicked() {
                            stop = true;
                        }
                        ui.small("End-to-end encrypted: the key is only in the link; the relay sees ciphertext only.");
                    }
                    Some(None) => {
                        ui.label("Relay server (your sshield sync Worker):");
                        ui.add(egui::TextEdit::singleline(&mut self.share_server_in).hint_text("https://sshield-sync.you.workers.dev").desired_width(f32::INFINITY));
                        ui.small("Viewers are read-only until you allow input. You can stop at any time.");
                        if ui.add_enabled(self.share_server_in.trim().starts_with("https://"), egui::Button::new("Start sharing")).clicked() {
                            start = true;
                        }
                        if !self.share_status.is_empty() {
                            ui.colored_label(c(self.theme.ansi[1]), &self.share_status);
                        }
                    }
                    None => {
                        ui.label("This tab can't be shared.");
                    }
                }
            });
            if start {
                match ShareLink::create(self.share_server_in.trim()) {
                    Ok(link) => {
                        self.share_status = "Connecting…".into();
                        let (tx, ctx2) = (self.tx.clone(), self.ctx.clone());
                        self.rt.spawn(async move {
                            let c3 = ctx2.clone();
                            let res = share::connect(&link, ShareRole::Host, move || {
                                c3.request_repaint()
                            })
                            .await;
                            let _ = tx.send(UiMsg::ShareStarted(tab_id, link, res));
                            ctx2.request_repaint();
                        });
                    }
                    Err(e) => self.share_status = e,
                }
            }
            if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                if let TabKind::Term(tt) = &mut t.kind {
                    if stop {
                        if let Some(sh) = tt.share.take() {
                            let _ = sh.conn.tx.send(ShareFrame::End);
                        }
                    }
                    if let (Some(a), Some(sh)) = (allow, &mut tt.share) {
                        sh.allow_input = a;
                        let _ = sh.conn.tx.send(ShareFrame::Allow {
                            allowed: a,
                            epoch: sh.epoch,
                        });
                    }
                }
            }
            if !open {
                self.share_dialog = None;
            }
        }
        // ---- guest: join with a link
        if self.show_join {
            let mut open = true;
            egui::Window::new("Join a shared terminal")
                .open(&mut open)
                .default_width(480.0)
                .show(ctx, |ui| {
                    ui.label("Paste the link the host sent you:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.join_link_in)
                            .hint_text("sshield://share?s=…")
                            .desired_width(f32::INFINITY),
                    );
                    let parsed = ShareLink::parse(&self.join_link_in);
                    if ui
                        .add_enabled(parsed.is_ok(), egui::Button::new("Join"))
                        .clicked()
                    {
                        if let Ok(link) = parsed {
                            self.share_status = "Connecting…".into();
                            let (tx, ctx2) = (self.tx.clone(), self.ctx.clone());
                            self.rt.spawn(async move {
                                let c3 = ctx2.clone();
                                let res = share::connect(&link, ShareRole::Guest, move || {
                                    c3.request_repaint()
                                })
                                .await;
                                let _ = tx.send(UiMsg::ShareJoined(res));
                                ctx2.request_repaint();
                            });
                        }
                    } else if !self.join_link_in.trim().is_empty() {
                        if let Err(e) = ShareLink::parse(&self.join_link_in) {
                            ui.colored_label(c(self.theme.ansi[1]), e);
                        }
                    }
                    if !self.share_status.is_empty() {
                        ui.label(&self.share_status);
                    }
                });
            if !open {
                self.show_join = false;
            }
        }
    }

    fn schedules_window(&mut self, ctx: &egui::Context) {
        if !self.show_schedules {
            return;
        }
        let mut open = true;
        egui::Window::new("Schedules").open(&mut open).default_width(560.0).show(ctx, |ui| {
            ui.small("Runs a command on a host at a set time. sshield must be open and unlocked; hosts that ask for a password each time will prompt.");
            let mut remove: Option<usize> = None;
            let mut toggle: Option<usize> = None;
            let t = now();
            for (i, s) in self.lib.schedules.iter().enumerate() {
                let host = self.lib.hosts.iter().find(|h| h.id == s.host_id).map(|h| h.label.clone()).unwrap_or("(deleted host)".into());
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong(&s.name);
                        ui.label(format!("on {host}"));
                        let when = if !s.enabled { "finished/paused".to_string() } else if s.run_at <= t { "due now".to_string() } else { format!("in {}", fmt_dur(Duration::from_secs(s.run_at - t))) };
                        ui.label(when);
                        if s.repeat_secs > 0 {
                            ui.label(format!("every {}", fmt_dur(Duration::from_secs(s.repeat_secs))));
                        }
                        if ui.small_button(if s.enabled { "Pause" } else { "Enable" }).clicked() {
                            toggle = Some(i);
                        }
                        if ui.small_button("✕").clicked() {
                            remove = Some(i);
                        }
                    });
                    ui.monospace(&s.command);
                    if !s.last_result.is_empty() {
                        ui.collapsing("Last result", |ui| ui.monospace(&s.last_result));
                    }
                });
            }
            if let Some(i) = toggle {
                self.mutate(|l| {
                    let s = &mut l.schedules[i];
                    s.enabled = !s.enabled;
                    if s.enabled && s.run_at <= t {
                        s.run_at = t + 5;
                    }
                });
            }
            if let Some(i) = remove {
                self.mutate(|l| {
                    l.schedules.remove(i);
                });
            }
            ui.separator();
            ui.strong("New schedule");
            ui.add(egui::TextEdit::singleline(&mut self.sched_name).hint_text("Name, e.g. nightly backup").desired_width(f32::INFINITY));
            let labels: Vec<String> = self.lib.hosts.iter().map(|h| h.label.clone()).collect();
            if self.sched_host >= labels.len() {
                self.sched_host = 0;
            }
            egui::ComboBox::from_label("Host").selected_text(labels.get(self.sched_host).cloned().unwrap_or_default()).show_ui(ui, |ui| {
                for (i, l) in labels.iter().enumerate() {
                    ui.selectable_value(&mut self.sched_host, i, l);
                }
            });
            ui.add(egui::TextEdit::singleline(&mut self.sched_cmd).hint_text("Command, e.g. sudo apt-get update").desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
            ui.horizontal(|ui| {
                ui.label("Run in");
                ui.add(egui::DragValue::new(&mut self.sched_delay).range(1..=999));
                egui::ComboBox::from_id_salt("sched_unit").selected_text(["minutes", "hours", "days"][self.sched_unit as usize]).show_ui(ui, |ui| {
                    for (i, n) in ["minutes", "hours", "days"].iter().enumerate() {
                        ui.selectable_value(&mut self.sched_unit, i as u8, *n);
                    }
                });
                ui.checkbox(&mut self.sched_repeat, "repeat at that interval");
            });
            let ok = !self.sched_cmd.trim().is_empty() && !labels.is_empty();
            if ui.add_enabled(ok, egui::Button::new("Add schedule")).clicked() {
                let secs = self.sched_delay as u64 * [60u64, 3600, 86400][self.sched_unit as usize];
                let host_id = self.lib.hosts[self.sched_host].id.clone();
                let sc = Schedule {
                    id: new_id(),
                    name: if self.sched_name.trim().is_empty() { self.sched_cmd.chars().take(24).collect() } else { self.sched_name.trim().to_string() },
                    host_id,
                    command: self.sched_cmd.trim().to_string(),
                    run_at: t + secs,
                    repeat_secs: if self.sched_repeat { secs } else { 0 },
                    enabled: true,
                    last_run: None,
                    last_result: String::new(),
                };
                self.mutate(|l| l.schedules.push(sc));
                self.sched_cmd.clear();
                self.sched_name.clear();
            }
        });
        if !open {
            self.show_schedules = false;
        }
    }

    fn export_hosts(&mut self, kind: &str, text: String) {
        let dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| self.data_dir.clone());
        let name = if kind == "json" {
            "sshield-hosts.json"
        } else {
            "sshield-ssh_config"
        };
        let path = dir.join(name);
        match std::fs::write(&path, text) {
            Ok(_) => self.toast(format!(
                "Exported {} hosts to {}",
                self.lib.hosts.len(),
                path.display()
            )),
            Err(e) => self.toast(format!("Export failed: {e}")),
        }
    }

    /// Termius-style home: a left navigation rail plus the selected view.
    fn home_shell(&mut self, ui: &mut egui::Ui) {
        let nav_bg = c(self.theme.bg);
        egui::Panel::left("home_nav")
            .resizable(false)
            .exact_size(176.0)
            .frame(
                egui::Frame::NONE
                    .fill(nav_bg)
                    .inner_margin(egui::Margin::symmetric(8, 12)),
            )
            .show(ui, |ui| {
                ui.label(RichText::new("LIBRARY").small().weak());
                ui.add_space(4.0);
                let counts = [
                    self.lib.hosts.len(),
                    self.lib.identities.len(),
                    self.lib.history.len(),
                    self.lib.hosts.iter().map(|h| h.forwards.len()).sum(),
                ];
                let items = [
                    ("Hosts", HomeView::Hosts),
                    ("Keychain", HomeView::Keychain),
                    ("History", HomeView::History),
                    ("Tunnels", HomeView::Tunnels),
                ];
                for ((label, view), count) in items.into_iter().zip(counts) {
                    if nav_item(ui, &self.theme, label, count, self.home_view == view) {
                        self.home_view = view;
                    }
                }
            });
        egui::Frame::NONE
            .inner_margin(14.0)
            .show(ui, |ui| match self.home_view {
                HomeView::Hosts => self.home(ui),
                HomeView::Keychain => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.settings_keys(ui));
                }
                HomeView::History => self.history_view(ui),
                HomeView::Tunnels => self.tunnels_view(ui),
            });
    }

    /// Every command you have run in a terminal (what autocomplete learns from).
    fn history_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("Command history");
        ui.add(
            egui::TextEdit::singleline(&mut self.history_q)
                .hint_text("Filter history…")
                .desired_width(360.0),
        );
        let q = self.history_q.to_lowercase();
        let rows: Vec<(usize, String)> = self
            .lib
            .history
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, c)| q.is_empty() || c.to_lowercase().contains(&q))
            .take(500)
            .map(|(i, c)| (i, c.clone()))
            .collect();
        if rows.is_empty() {
            ui.add_space(8.0);
            ui.label(
                "Nothing here yet. Commands you type in a terminal show up here, newest first.",
            );
        }
        let mut delete: Option<usize> = None;
        let mut save: Option<String> = None;
        let mut clear_all = false;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, cmd) in &rows {
                    ui.horizontal(|ui| {
                        ui.add(egui::Label::new(RichText::new(cmd).monospace()).truncate());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Delete").clicked() {
                                delete = Some(*i);
                            }
                            if ui
                                .small_button("{ } Save")
                                .on_hover_text("Save as snippet")
                                .clicked()
                            {
                                save = Some(cmd.clone());
                            }
                            if ui.small_button("Copy").clicked() {
                                ui.ctx().copy_text(cmd.clone());
                            }
                        });
                    });
                }
                if !rows.is_empty() {
                    ui.add_space(8.0);
                    if ui.button("Clear all history").clicked() {
                        clear_all = true;
                    }
                }
            });
        if let Some(i) = delete {
            self.mutate(|l| {
                if i < l.history.len() {
                    l.history.remove(i);
                }
            });
        }
        if let Some(cmd) = save {
            self.mutate(|l| {
                l.snippets.push(Snippet {
                    id: new_id(),
                    name: cmd.chars().take(32).collect(),
                    command: cmd,
                    tags: vec![],
                })
            });
            self.toast("Saved as a snippet");
        }
        if clear_all {
            self.mutate(|l| l.history.clear());
        }
    }

    /// Port forwards: the ones saved on hosts, and the ones live right now.
    fn tunnels_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("Tunnels");
        ui.label("Port forwards start automatically when you connect to a host that has them. Edit a host to add or change them.");
        ui.add_space(8.0);
        let mut live: Vec<String> = vec![];
        for t in &self.tabs {
            if let TabKind::Term(tt) = &t.kind {
                for f in &tt.forwards {
                    let n = f.connections.load(std::sync::atomic::Ordering::Relaxed);
                    live.push(format!(
                        "{}  ·  {}  ({} connections)",
                        tt.host.label,
                        describe_forward(&f.spec, f.bound_port),
                        n
                    ));
                }
            }
        }
        ui.label(RichText::new(format!("● Live now ({})", live.len())).strong());
        if live.is_empty() {
            ui.small("No active tunnels. Connect to a host with forwards to start them.");
        }
        for l in &live {
            ui.label(RichText::new(l).monospace());
        }
        ui.add_space(12.0);
        ui.label(RichText::new("Saved on hosts").strong());
        let mut connect: Option<Host> = None;
        let mut any = false;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for h in self.lib.hosts.iter().filter(|h| !h.forwards.is_empty()) {
                    any = true;
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.strong(&h.label);
                            ui.label(
                                RichText::new(format!("{}@{}", h.username, h.hostname)).weak(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("Connect & start").clicked() {
                                    connect = Some(h.clone());
                                }
                            });
                        });
                        for f in &h.forwards {
                            ui.label(RichText::new(describe_forward(f, f.bind_port)).monospace());
                        }
                    });
                }
            });
        if !any {
            ui.small("No host has port forwards yet.");
        }
        if let Some(h) = connect {
            self.open_host(h);
        }
    }

    fn home(&mut self, ui: &mut egui::Ui) {
        let mut actions: Vec<Action> = vec![];
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Search hosts, tags, groups…")
                    .desired_width(280.0),
            );
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.quick)
                    .hint_text("Quick connect: user@host[:port]")
                    .desired_width(280.0),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.quick_connect();
            }
            if ui.button(RichText::new("New host").strong()).clicked() {
                let mut h = Host::new(
                    "",
                    "",
                    &std::env::var("USER")
                        .or_else(|_| std::env::var("USERNAME"))
                        .unwrap_or_default(),
                );
                h.group = String::new();
                self.editor = Some(HostEditor::new(h, true));
            }
            ui.menu_button("Export hosts", |ui| {
                ui.small("Passwords and passphrases are never exported.");
                if ui.button("JSON (re-importable backup)").clicked() {
                    self.export_hosts("json", export::hosts_json(&self.lib));
                    ui.close();
                }
                if ui.button("OpenSSH config").clicked() {
                    self.export_hosts("ssh_config", export::ssh_config(&self.lib));
                    ui.close();
                }
                if ui.button("Copy JSON to clipboard").clicked() {
                    ui.ctx().copy_text(export::hosts_json(&self.lib));
                    self.toast("Hosts copied to clipboard");
                    ui.close();
                }
            });
            if ui.button("Import ~/.ssh/config").clicked() {
                let imported = sshconfig::import_default();
                let existing: Vec<String> = self
                    .lib
                    .hosts
                    .iter()
                    .map(|h| format!("{}|{}|{}", h.hostname, h.port, h.username))
                    .collect();
                let fresh: Vec<Host> = imported
                    .into_iter()
                    .filter(|h| {
                        !existing.contains(&format!("{}|{}|{}", h.hostname, h.port, h.username))
                    })
                    .collect();
                let n = fresh.len();
                self.mutate(|l| l.hosts.extend(fresh));
                self.toast(format!("Imported {n} hosts"));
            }
        });
        ui.add_space(8.0);
        let q = self.search.to_lowercase();
        let hosts: Vec<Host> = self
            .lib
            .hosts
            .iter()
            .filter(|h| {
                q.is_empty()
                    || h.label.to_lowercase().contains(&q)
                    || h.hostname.to_lowercase().contains(&q)
                    || h.group.to_lowercase().contains(&q)
                    || h.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .cloned()
            .collect();
        if self.lib.hosts.is_empty() {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.heading("No hosts yet");
                ui.label("Add one with “New host”, type user@host above to connect right away, or import your ~/.ssh/config.");
            });
        }
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut groups: Vec<String> = hosts.iter().map(|h| h.group.clone()).collect();
                groups.sort();
                groups.dedup();
                let favs: Vec<&Host> = hosts.iter().filter(|h| h.favorite).collect();
                if !favs.is_empty() {
                    section_title(ui, "Favorites");
                    host_grid(ui, &favs, &self.theme, &mut actions, "fav");
                    ui.add_space(10.0);
                }
                let mut recents: Vec<&Host> = hosts
                    .iter()
                    // favourites are already shown above
                    .filter(|h| h.last_connected.is_some() && !h.favorite)
                    .collect();
                recents.sort_by_key(|h| std::cmp::Reverse(h.last_connected));
                recents.truncate(4);
                if !recents.is_empty() && q.is_empty() {
                    section_title(ui, "Recent");
                    host_grid(ui, &recents, &self.theme, &mut actions, "recent");
                    ui.add_space(10.0);
                }
                for g in groups {
                    let list: Vec<&Host> = hosts.iter().filter(|h| h.group == g).collect();
                    let title = if g.is_empty() {
                        "All hosts".to_string()
                    } else {
                        g.clone()
                    };
                    egui::CollapsingHeader::new(
                        RichText::new(format!("{title}  ({})", list.len())).strong(),
                    )
                    .id_salt(format!("grp-{g}"))
                    .default_open(true)
                    .show(ui, |ui| {
                        host_grid(ui, &list, &self.theme, &mut actions, &format!("g-{g}"));
                    });
                }
            });
        for a in actions {
            match a {
                Action::Connect(id) => {
                    if let Some(h) = self.lib.host(&id).cloned() {
                        self.open_host(h)
                    }
                }
                Action::Sftp(id) => {
                    if let Some(h) = self.lib.host(&id).cloned() {
                        self.open_sftp(h)
                    }
                }
                Action::Edit(id) => {
                    if let Some(h) = self.lib.host(&id).cloned() {
                        self.editor = Some(HostEditor::new(h, false))
                    }
                }
                Action::Duplicate(id) => {
                    if let Some(mut h) = self.lib.host(&id).cloned() {
                        h.id = new_id();
                        h.label = format!("{} (copy)", h.label);
                        h.last_connected = None;
                        self.mutate(|l| l.hosts.push(h));
                    }
                }
                Action::Delete(id) => self.confirm_delete = Some(id),
                Action::Favorite(id) => self.mutate(|l| {
                    if let Some(h) = l.hosts.iter_mut().find(|h| h.id == id) {
                        h.favorite = !h.favorite;
                    }
                }),
            }
        }
    }

    // ---------------------------------------------------------- dialogs

    fn dialogs(&mut self, ctx: &egui::Context) {
        self.prompt_dialog(ctx);
        self.host_editor_window(ctx);
        self.snippets_window(ctx);
        self.palette_window(ctx);
        self.schedules_window(ctx);
        self.share_windows(ctx);
        self.settings_window(ctx);
        if let Some(id) = self.confirm_delete.clone() {
            let name = self
                .lib
                .host(&id)
                .map(|h| h.label.clone())
                .unwrap_or_default();
            egui::Window::new("Delete host")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("Delete “{name}”? This cannot be undone."));
                    ui.horizontal(|ui| {
                        if ui.button("Delete").clicked() {
                            self.mutate(|l| {
                                l.hosts.retain(|h| h.id != id);
                                for h in &mut l.hosts {
                                    if h.jump.as_deref() == Some(&id) {
                                        h.jump = None;
                                    }
                                }
                            });
                            self.confirm_delete = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_delete = None;
                        }
                    });
                });
        }
    }

    fn prompt_dialog(&mut self, ctx: &egui::Context) {
        let red = c(self.theme.ansi[1]);
        let Some(p) = self.pending.front_mut() else {
            return;
        };
        let mut done = false;
        match p {
            Pending::HostKey(q, reply) => {
                egui::Window::new(if q.changed { "⚠ HOST KEY CHANGED" } else { "Unknown host key" }).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                    if q.changed {
                        ui.colored_label(red, "The key for this host is different from the one on record.\nSomeone may be intercepting your connection (man-in-the-middle), or the server was reinstalled.");
                    } else {
                        ui.label("The authenticity of this host can't be established yet.");
                    }
                    ui.add_space(6.0);
                    ui.label(format!("{}:{}", q.host, q.port));
                    ui.label(RichText::new(format!("{}  {}", q.algorithm, q.fingerprint)).monospace());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let go = if q.changed { "Connect once (don't save)" } else { "Trust & connect" };
                        if ui.button(go).clicked() {
                            if let Some(r) = reply.take() {
                                let _ = r.send(true);
                            }
                            done = true;
                        }
                        if ui.button("Cancel").clicked() {
                            if let Some(r) = reply.take() {
                                let _ = r.send(false);
                            }
                            done = true;
                        }
                    });
                });
            }
            Pending::Secret {
                prompt,
                echo,
                value,
                reply,
            } => {
                egui::Window::new("Authentication")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.label(prompt.as_str());
                        let r = ui.add(
                            egui::TextEdit::singleline(value)
                                .password(!*echo)
                                .desired_width(280.0),
                        );
                        // Read Enter *before* touching focus: re-requesting focus in the same frame cancels `lost_focus`.
                        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if !enter && ui.memory(|m| m.focused().is_none()) {
                            r.request_focus();
                        }
                        ui.horizontal(|ui| {
                            if ui.button("OK").clicked() || enter {
                                if let Some(rp) = reply.take() {
                                    let _ = rp.send(Some(std::mem::take(value)));
                                }
                                done = true;
                            }
                            if ui.button("Cancel").clicked() {
                                if let Some(rp) = reply.take() {
                                    let _ = rp.send(None);
                                }
                                done = true;
                            }
                        });
                    });
            }
        }
        if done {
            self.pending.pop_front();
        }
    }

    fn host_editor_window(&mut self, ctx: &egui::Context) {
        let Some(ed) = &mut self.editor else { return };
        let mut save = false;
        let mut cancel = false;
        let hosts_for_jump: Vec<(Id, String)> = self
            .lib
            .hosts
            .iter()
            .filter(|h| h.id != ed.host.id)
            .map(|h| (h.id.clone(), h.label.clone()))
            .collect();
        let identities: Vec<(Id, String)> = self
            .lib
            .identities
            .iter()
            .map(|i| (i.id.clone(), i.name.clone()))
            .collect();
        let themes = theme::themes();
        egui::Window::new(if ed.is_new {
            "Unknown host key"
        } else {
            "Edit host"
        })
        .collapsible(false)
        .default_width(520.0)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height(560.0)
                .show(ui, |ui| {
                    egui::Grid::new("host_form")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Label");
                            ui.text_edit_singleline(&mut ed.host.label);
                            ui.end_row();
                            ui.label("Hostname / IP");
                            ui.text_edit_singleline(&mut ed.host.hostname);
                            ui.end_row();
                            ui.label("Port");
                            ui.add(egui::DragValue::new(&mut ed.host.port).range(1..=65535));
                            ui.end_row();
                            ui.label("Username");
                            ui.text_edit_singleline(&mut ed.host.username);
                            ui.end_row();
                            ui.label("Authentication");
                            ui.horizontal(|ui| {
                                ui.selectable_value(&mut ed.auth_kind, 0, "Ask");
                                ui.selectable_value(&mut ed.auth_kind, 1, "Password");
                                ui.selectable_value(&mut ed.auth_kind, 2, "Saved key");
                                ui.selectable_value(&mut ed.auth_kind, 3, "Key file");
                            });
                            ui.end_row();
                            match ed.auth_kind {
                                1 => {
                                    ui.label("Password");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut ed.password).password(true),
                                    );
                                    ui.end_row();
                                }
                                2 => {
                                    ui.label("Key");
                                    egui::ComboBox::from_id_salt("ident")
                                        .selected_text(
                                            identities
                                                .iter()
                                                .find(|i| i.0 == ed.identity)
                                                .map(|i| i.1.clone())
                                                .unwrap_or_else(|| "choose…".into()),
                                        )
                                        .show_ui(ui, |ui| {
                                            for (id, name) in &identities {
                                                ui.selectable_value(
                                                    &mut ed.identity,
                                                    id.clone(),
                                                    name,
                                                );
                                            }
                                        });
                                    ui.end_row();
                                }
                                3 => {
                                    ui.label("Key file");
                                    ui.text_edit_singleline(&mut ed.keyfile);
                                    ui.end_row();
                                    ui.label("Passphrase");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut ed.keypass).password(true),
                                    );
                                    ui.end_row();
                                }
                                _ => {}
                            }
                            ui.label("Group");
                            ui.text_edit_singleline(&mut ed.host.group);
                            ui.end_row();
                            ui.label("Tags");
                            ui.add(
                                egui::TextEdit::singleline(&mut ed.tags)
                                    .hint_text("prod, db, eu-west"),
                            );
                            ui.end_row();
                            ui.label("Jump host");
                            egui::ComboBox::from_id_salt("jump")
                                .selected_text(
                                    hosts_for_jump
                                        .iter()
                                        .find(|h| Some(&h.0) == ed.host.jump.as_ref())
                                        .map(|h| h.1.clone())
                                        .unwrap_or_else(|| "none".into()),
                                )
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut ed.host.jump, None, "none");
                                    for (id, name) in &hosts_for_jump {
                                        ui.selectable_value(
                                            &mut ed.host.jump,
                                            Some(id.clone()),
                                            name,
                                        );
                                    }
                                });
                            ui.end_row();
                            ui.label("VPN");
                            egui::ComboBox::from_id_salt("vpn")
                                .selected_text(
                                    [
                                        "Follow global setting",
                                        "Always require VPN",
                                        "Never use VPN",
                                    ][ed.vpn_choice.min(2)],
                                )
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut ed.vpn_choice,
                                        0,
                                        "Follow global setting",
                                    );
                                    ui.selectable_value(
                                        &mut ed.vpn_choice,
                                        1,
                                        "Always require VPN",
                                    );
                                    ui.selectable_value(&mut ed.vpn_choice, 2, "Never use VPN");
                                });
                            ui.end_row();
                            ui.label("Terminal theme");
                            egui::ComboBox::from_id_salt("hth")
                                .selected_text(if ed.theme.is_empty() {
                                    "global default"
                                } else {
                                    ed.theme.as_str()
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut ed.theme,
                                        String::new(),
                                        "global default",
                                    );
                                    for t in &themes {
                                        ui.selectable_value(
                                            &mut ed.theme,
                                            t.name.to_string(),
                                            t.name,
                                        );
                                    }
                                });
                            ui.end_row();
                            ui.label("Keep-alive (s)");
                            ui.add(
                                egui::DragValue::new(&mut ed.host.keepalive_secs).range(0..=600),
                            );
                            ui.end_row();
                            ui.label("Run after login");
                            ui.add(
                                egui::TextEdit::multiline(&mut ed.startup)
                                    .desired_rows(2)
                                    .hint_text("one command per line"),
                            );
                            ui.end_row();
                            ui.label("Environment");
                            ui.add(
                                egui::TextEdit::multiline(&mut ed.env)
                                    .desired_rows(2)
                                    .hint_text("KEY=value (server must allow AcceptEnv)"),
                            );
                            ui.end_row();
                            ui.label("Notes");
                            ui.add(egui::TextEdit::multiline(&mut ed.host.notes).desired_rows(2));
                            ui.end_row();
                        });
                    ui.separator();
                    ui.label(RichText::new("Port forwarding").strong());
                    let mut remove: Option<usize> = None;
                    for (i, f) in ed.host.forwards.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt(("fk", i))
                                .width(90.0)
                                .selected_text(match f.kind {
                                    ForwardKind::Local => "Local -L",
                                    ForwardKind::Remote => "Remote -R",
                                    ForwardKind::Dynamic => "SOCKS -D",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut f.kind,
                                        ForwardKind::Local,
                                        "Local -L",
                                    );
                                    ui.selectable_value(
                                        &mut f.kind,
                                        ForwardKind::Remote,
                                        "Remote -R",
                                    );
                                    ui.selectable_value(
                                        &mut f.kind,
                                        ForwardKind::Dynamic,
                                        "SOCKS -D",
                                    );
                                });
                            ui.add(
                                egui::TextEdit::singleline(&mut f.bind_host).desired_width(80.0),
                            );
                            ui.add(egui::DragValue::new(&mut f.bind_port));
                            if f.kind != ForwardKind::Dynamic {
                                ui.label("→");
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.dest_host)
                                        .desired_width(110.0),
                                );
                                ui.add(egui::DragValue::new(&mut f.dest_port));
                            }
                            if ui.small_button("✕").clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                    if let Some(i) = remove {
                        ed.host.forwards.remove(i);
                    }
                    if ui.button("Add forward").clicked() {
                        ed.host.forwards.push(PortForward {
                            kind: ForwardKind::Local,
                            bind_host: "127.0.0.1".into(),
                            bind_port: 8080,
                            dest_host: "localhost".into(),
                            dest_port: 80,
                        });
                    }
                });
            if !ed.error.is_empty() {
                ui.colored_label(egui::Color32::LIGHT_RED, &ed.error);
            }
            ui.horizontal(|ui| {
                if ui.button(RichText::new("Save").strong()).clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if save {
            let ed = self.editor.as_mut().unwrap();
            match ed.build() {
                Ok(h) => {
                    self.mutate(|l| {
                        if let Some(slot) = l.hosts.iter_mut().find(|x| x.id == h.id) {
                            *slot = h;
                        } else {
                            l.hosts.push(h);
                        }
                    });
                    self.editor = None;
                }
                Err(e) => ed.error = e,
            }
        } else if cancel {
            self.editor = None;
        }
    }

    fn snippets_window(&mut self, ctx: &egui::Context) {
        if !self.show_snippets {
            return;
        }
        let mut open = true;
        let mut run: Option<(String, bool)> = None;
        let mut delete: Option<Id> = None;
        let mut add = false;
        egui::Window::new("Snippets").open(&mut open).default_width(420.0).show(ctx, |ui| {
            ui.small("Reusable commands. “Run” types into the active terminal; “All” sends to every open terminal (multi-exec).");
            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                for s in &self.lib.snippets {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&s.name).strong());
                        ui.label(RichText::new(&s.command).monospace().weak());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Delete").clicked() {
                                delete = Some(s.id.clone());
                            }
                            if ui.small_button("All").clicked() {
                                run = Some((s.command.clone(), true));
                            }
                            if ui.small_button("Run").clicked() {
                                run = Some((s.command.clone(), false));
                            }
                        });
                    });
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.snippet_draft.0).hint_text("name").desired_width(100.0));
                ui.add(egui::TextEdit::singleline(&mut self.snippet_draft.1).hint_text("command").desired_width(200.0));
                if ui.button("Add").clicked() && !self.snippet_draft.1.trim().is_empty() {
                    add = true;
                }
            });
        });
        if !open {
            self.show_snippets = false;
        }
        if add {
            let (n, cmd) = std::mem::take(&mut self.snippet_draft);
            let name = if n.trim().is_empty() {
                cmd.chars().take(24).collect()
            } else {
                n
            };
            self.mutate(|l| {
                l.snippets.push(Snippet {
                    id: new_id(),
                    name,
                    command: cmd,
                    tags: vec![],
                })
            });
        }
        if let Some(id) = delete {
            self.mutate(|l| l.snippets.retain(|s| s.id != id));
        }
        if let Some((cmd, all)) = run {
            let bytes = format!("{cmd}\r").into_bytes();
            if all {
                self.send_to_all(&bytes)
            } else {
                self.send_to_active(&bytes)
            }
            self.mutate(|l| l.push_history(&cmd));
        }
    }

    fn palette_window(&mut self, ctx: &egui::Context) {
        let Some(q) = &mut self.palette else { return };
        let mut close = false;
        let mut choose: Option<Host> = None;
        let mut snippet: Option<String> = None;
        let ql = q.to_lowercase();
        let hosts: Vec<&Host> = self
            .lib
            .hosts
            .iter()
            .filter(|h| {
                ql.is_empty()
                    || fuzzy(
                        &ql,
                        &format!("{} {} {}", h.label, h.hostname, h.tags.join(" ")).to_lowercase(),
                    )
            })
            .take(8)
            .collect();
        let snips: Vec<&Snippet> = self
            .lib
            .snippets
            .iter()
            .filter(|s| !ql.is_empty() && fuzzy(&ql, &s.name.to_lowercase()))
            .take(4)
            .collect();
        egui::Window::new("palette")
            .title_bar(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_TOP, [0.0, 80.0])
            .fixed_size([480.0, 0.0])
            .show(ctx, |ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(q)
                        .hint_text("Connect to… (Esc to close)")
                        .desired_width(f32::INFINITY),
                );
                r.request_focus();
                for (i, h) in hosts.iter().enumerate() {
                    let label = format!("{}   {}@{}", h.label, h.username, h.hostname);
                    if ui.selectable_label(i == 0, label).clicked() {
                        choose = Some((*h).clone());
                    }
                }
                for s in &snips {
                    if ui
                        .selectable_label(false, format!("{{ }}  {}  {}", s.name, s.command))
                        .clicked()
                    {
                        snippet = Some(s.command.clone());
                    }
                }
                if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    if let Some(h) = hosts.first() {
                        choose = Some((*h).clone());
                    }
                }
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    close = true;
                }
            });
        if choose.is_some() || snippet.is_some() || close {
            self.palette = None;
        }
        if let Some(h) = choose {
            self.open_host(h);
        }
        if let Some(cmd) = snippet {
            self.send_to_active(format!("{cmd}\r").as_bytes());
        }
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let mut open = true;
        let before = self.lib.settings.clone();
        egui::Window::new("Settings").open(&mut open).default_size([620.0, 520.0]).show(ctx, |ui| {
            ui.horizontal(|ui| {
                for (t, n) in [
                    (SettingsTab::General, "General"),
                    (SettingsTab::Vpn, "VPN"),
                    (SettingsTab::Security, "Security & Sync"),
                    (SettingsTab::Highlights, "Highlights"),
                    (SettingsTab::About, "About"),
                ] {
                    ui.selectable_value(&mut self.settings_tab, t, n);
                }
            });
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| match self.settings_tab {
                SettingsTab::General => self.settings_general(ui),
                SettingsTab::Vpn => self.settings_vpn(ui),
                SettingsTab::Security => self.settings_security(ui),
                SettingsTab::Highlights => self.settings_highlights(ui),
                SettingsTab::About => {
                    ui.heading("sshield");
                    ui.label(format!("version {}", env!("CARGO_PKG_VERSION")));
                    ui.label("Free and open source (Apache-2.0). No accounts, no telemetry (the optional update check only contacts GitHub), no paywalls.");
                    ui.label(format!("Data directory: {}", self.data_dir.display()));
                    ui.separator();
                    ui.checkbox(&mut self.lib.settings.check_updates, "Check for updates at startup (contacts api.github.com only)");
                    if ui.button("Check for updates now").clicked() {
                        self.check_update(true);
                    }
                }
            });
        });
        if !open {
            self.show_settings = false;
        }
        if before != self.lib.settings {
            self.dirty = true;
            self.apply_theme();
        }
    }

    fn settings_general(&mut self, ui: &mut egui::Ui) {
        let st = &mut self.lib.settings;
        egui::Grid::new("gen")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Theme");
                egui::ComboBox::from_id_salt("theme")
                    .selected_text(st.theme.clone())
                    .show_ui(ui, |ui| {
                        for t in theme::themes() {
                            ui.selectable_value(&mut st.theme, t.name.to_string(), t.name);
                        }
                    });
                ui.end_row();
                ui.label("Accent colour");
                let mut col = c(st.accent);
                if ui.color_edit_button_srgba(&mut col).changed() {
                    st.accent = ((col.r() as u32) << 16) | ((col.g() as u32) << 8) | col.b() as u32;
                }
                ui.end_row();
                ui.label("Terminal font size");
                ui.add(egui::Slider::new(&mut st.font_size, 8.0..=32.0));
                ui.end_row();
                ui.label("Font file (.ttf)");
                ui.add(
                    egui::TextEdit::singleline(&mut st.font_family)
                        .hint_text(r"C:\Windows\Fonts\CascadiaMono.ttf"),
                );
                ui.end_row();
                ui.label("UI scale");
                ui.add(egui::Slider::new(&mut st.ui_scale, 0.8..=1.8));
                ui.end_row();
                ui.label("Scrollback lines");
                ui.add(
                    egui::DragValue::new(&mut st.scrollback)
                        .range(0..=200_000)
                        .speed(100),
                );
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut st.copy_on_select, "Copy on select");
                ui.end_row();
                ui.label("");
                ui.checkbox(
                    &mut st.wheel_sends_arrows,
                    "Mouse wheel sends arrow keys in full-screen apps (tmux, less, vim)",
                );
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut st.cursor_blink, "Blinking cursor");
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut st.log_sessions, "Log sessions to files (raw output)");
                ui.end_row();
                if st.log_sessions {
                    ui.label("Log folder");
                    ui.add(
                        egui::TextEdit::singleline(&mut st.log_dir)
                            .hint_text("(default: data dir/logs)"),
                    );
                    ui.end_row();
                }
            });
        ui.small("Scrollback applies to newly opened sessions.");
    }

    fn settings_vpn(&mut self, ui: &mut egui::Ui) {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        let rt = self.rt.clone();
        let mgr = self.vpn.clone();
        let p = &mut self.lib.settings.vpn;
        ui.heading("Force SSH through a VPN");
        ui.label("When enabled, every SSH connection is (1) refused unless the tunnel interface is up, (2) refused unless the OS routes the destination through that interface, and (3) bound to that interface at the socket level. There is no fallback to your normal connection.");
        ui.add_space(6.0);
        ui.checkbox(&mut p.enabled, "Require VPN for all SSH connections");
        ui.small("Per-host overrides (always / never) are in each host's settings.");
        ui.add_space(4.0);
        egui::Grid::new("vpn").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Tunnel type");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut p.kind, VpnKind::WireGuard, "WireGuard");
                ui.selectable_value(&mut p.kind, VpnKind::OpenVpn, "OpenVPN");
                ui.selectable_value(&mut p.kind, VpnKind::Existing, "Already running");
            });
            ui.end_row();
            if p.kind != VpnKind::Existing {
                ui.label(if p.kind == VpnKind::WireGuard { "Config (.conf)" } else { "Config (.ovpn)" });
                ui.text_edit_singleline(&mut p.config_path);
                ui.end_row();
            }
            ui.label("Interface name");
            ui.add(egui::TextEdit::singleline(&mut p.interface).hint_text(match p.kind {
                VpnKind::WireGuard => "(default: config file name, e.g. wg0)",
                VpnKind::OpenVpn => "e.g. tun0  /  \"OpenVPN Data Channel Offload\"  /  \"Local Area Connection\"",
                VpnKind::Existing => "name of the VPN adapter",
            }));
            ui.end_row();
            if p.kind != VpnKind::Existing {
                ui.label("Executable");
                ui.add(egui::TextEdit::singleline(&mut p.executable).hint_text("(auto: wg-quick / wireguard.exe / openvpn)"));
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut p.auto_start, "Start the tunnel automatically when needed");
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut p.auto_stop, "Stop it again when the last session closes / app exits");
                ui.end_row();
                ui.label("Start timeout (s)");
                ui.add(egui::DragValue::new(&mut p.start_timeout_secs).range(5..=180));
                ui.end_row();
            }
            ui.label("");
            ui.checkbox(&mut p.fail_closed, "Fail closed if the route can't be verified (recommended)");
            ui.end_row();
        });
        ui.add_space(6.0);
        ui.small("Starting a tunnel needs administrator/root rights (WireGuard service install on Windows, wg-quick/openvpn on Linux). If you'd rather not run sshield elevated, start the VPN yourself and choose “Already running”.");
        ui.small("Hostnames are resolved by the system resolver before the connection is pinned; use IP addresses or VPN-provided DNS if DNS leakage matters.");
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Test against");
            ui.add(
                egui::TextEdit::singleline(&mut self.vpn_test_target)
                    .hint_text("IP of an SSH host")
                    .desired_width(180.0),
            );
            if ui.button("Test VPN").clicked() {
                let policy = p.clone();
                let target = self.vpn_test_target.trim().to_string();
                rt.spawn(async move {
                    let msg = async {
                        let b = mgr.ensure_up(&policy).await.map_err(|e| e.to_string())?;
                        let mut s = format!("Tunnel '{}' is up", b.iface);
                        if !target.is_empty() {
                            let ip: std::net::IpAddr = target
                                .parse()
                                .map_err(|_| "test target must be an IP address".to_string())?;
                            vpn::verify_route(&b, ip, true)
                                .await
                                .map_err(|e| e.to_string())?;
                            s.push_str(&format!("; {ip} is routed through it"));
                        }
                        Ok::<_, String>(s)
                    }
                    .await;
                    let _ = tx.send(UiMsg::Toast(match msg {
                        Ok(s) => s,
                        Err(e) => format!("VPN test failed: {e}"),
                    }));
                    ctx.request_repaint();
                });
            }
        });
    }

    fn settings_keys(&mut self, ui: &mut egui::Ui) {
        ui.heading("SSH keys");
        ui.label("Private keys live only inside the encrypted vault.");
        let mut delete: Option<Id> = None;
        for i in &self.lib.identities {
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(self.sel_identity.as_ref() == Some(&i.id), i.name.clone())
                    .clicked()
                {
                    self.sel_identity = Some(i.id.clone());
                }
                if ui.small_button("Delete").clicked() {
                    delete = Some(i.id.clone());
                }
            });
        }
        if let Some(id) = delete {
            self.mutate(|l| l.identities.retain(|i| i.id != id));
            self.sel_identity = None;
        }
        if let Some(i) = self
            .sel_identity
            .as_ref()
            .and_then(|id| self.lib.identity(id))
        {
            match sshield_core::russh::keys::decode_secret_key(
                &i.private_key,
                i.passphrase.as_deref(),
            )
            .and_then(|k| k.public_key().to_openssh().map_err(Into::into))
            {
                Ok(mut pubkey) => {
                    ui.label("Public key (add to the server's authorized_keys):");
                    ui.add(
                        egui::TextEdit::multiline(&mut pubkey)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                    if ui.button("Copy public key").clicked() {
                        ui.ctx().copy_text(pubkey);
                    }
                }
                Err(e) => {
                    ui.colored_label(egui::Color32::LIGHT_RED, format!("Cannot read key: {e}"));
                }
            }
        }
        ui.separator();
        ui.label(RichText::new("Add a key").strong());
        ui.add(
            egui::TextEdit::singleline(&mut self.key_name)
                .hint_text("name")
                .desired_width(200.0),
        );
        ui.horizontal(|ui| {
            if ui.button("Generate Ed25519").clicked() {
                let name = if self.key_name.trim().is_empty() {
                    "new-key".to_string()
                } else {
                    self.key_name.trim().to_string()
                };
                match ssh::generate_ed25519(&name) {
                    Ok((pem, _)) => {
                        let id = new_id();
                        self.sel_identity = Some(id.clone());
                        self.mutate(|l| {
                            l.identities.push(Identity {
                                id,
                                name,
                                private_key: pem,
                                passphrase: None,
                            })
                        });
                        self.key_name.clear();
                        self.key_error.clear();
                    }
                    Err(e) => self.key_error = e.to_string(),
                }
            }
        });
        ui.label("…or import (path to a key file, or paste the key text):");
        ui.add(
            egui::TextEdit::multiline(&mut self.key_import)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .font(egui::TextStyle::Monospace),
        );
        ui.add(
            egui::TextEdit::singleline(&mut self.key_pass)
                .password(true)
                .hint_text("passphrase (if the key has one)"),
        );
        if ui.button("Import").clicked() {
            let src = self.key_import.trim().to_string();
            let text = if src.contains("PRIVATE KEY") || src.starts_with("PuTTY-User-Key-File") {
                src.clone()
            } else {
                std::fs::read_to_string(&src).unwrap_or_default()
            };
            let pass = (!self.key_pass.is_empty()).then(|| self.key_pass.clone());
            match sshield_core::russh::keys::decode_secret_key(&text, pass.as_deref()) {
                Ok(_) => {
                    let name = if self.key_name.trim().is_empty() {
                        "imported-key".to_string()
                    } else {
                        self.key_name.trim().to_string()
                    };
                    let id = new_id();
                    self.sel_identity = Some(id.clone());
                    self.mutate(|l| {
                        l.identities.push(Identity {
                            id,
                            name,
                            private_key: text,
                            passphrase: pass,
                        })
                    });
                    self.key_import.clear();
                    self.key_pass.clear();
                    self.key_error.clear();
                }
                Err(e) => {
                    self.key_error =
                        format!("Could not read key: {e} (wrong passphrase, or not a key file?)")
                }
            }
        }
        if !self.key_error.is_empty() {
            ui.colored_label(egui::Color32::LIGHT_RED, &self.key_error);
        }
    }

    fn settings_security(&mut self, ui: &mut egui::Ui) {
        ui.heading("Master password");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.new_pw)
                    .password(true)
                    .hint_text("new master password (min 8)"),
            );
            if ui.button("Change").clicked() {
                if self.new_pw.chars().count() < 8 {
                    self.toast("Use at least 8 characters");
                } else if let Some(v) = &mut self.vault {
                    match v.change_password(&self.new_pw, &self.lib) {
                        Ok(_) => {
                            self.new_pw.clear();
                            self.toasts
                                .push(("Master password changed".into(), Instant::now()));
                        }
                        Err(e) => self.toasts.push((format!("Failed: {e}"), Instant::now())),
                    }
                }
            }
        });
        ui.separator();
        ui.heading("Sync (no account needed)");
        ui.label("Point this at a folder that Dropbox / OneDrive / iCloud / Syncthing / a NAS already syncs. sshield writes the encrypted vault there on every change. Open the same file on another machine by copying it into that machine's data directory. The file is useless without your master password.");
        ui.add(
            egui::TextEdit::singleline(&mut self.lib.settings.sync_dir)
                .hint_text("e.g. D:\\Dropbox\\sshield")
                .desired_width(f32::INFINITY),
        );
        ui.small("Mirroring is one-way (this machine → folder); sshield does not merge concurrent edits from two machines.");
        ui.separator();
        self.settings_sync_server(ui);
        ui.separator();
        ui.label(format!("Vault file: {}", self.vault_path().display()));
        ui.label(format!("Known hosts: {}", self.known_hosts().display()));
    }

    fn settings_sync_server(&mut self, ui: &mut egui::Ui) {
        ui.heading("Sync server (end-to-end encrypted)");
        ui.label("Your vault is encrypted on this device with your master password before upload; the server only stores ciphertext. Self-host the free Cloudflare Worker in server/cloudflare (see its README).");
        if self.sync.enabled() {
            ui.label(format!(
                "Connected: {} · account “{}”",
                self.sync.url, self.sync.account
            ));
            if !self.sync_status.is_empty() {
                ui.label(&self.sync_status);
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.sync_busy, egui::Button::new("Sync now"))
                    .clicked()
                {
                    self.sync_run(SyncMode::Auto);
                }
                if ui.button("Disconnect").clicked() {
                    self.sync = SyncConfig::default();
                    let _ = self.sync.save(&self.data_dir);
                    self.sync_conflict = None;
                    self.sync_status.clear();
                }
            });
            if let Some(r) = self.sync_conflict {
                ui.colored_label(
                    c(self.theme.ansi[3]),
                    format!("Server is at revision {r}; choose which copy wins:"),
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!self.sync_busy, egui::Button::new("Use server version"))
                        .clicked()
                    {
                        self.sync_run(SyncMode::UseServer);
                    }
                    if ui
                        .add_enabled(
                            !self.sync_busy,
                            egui::Button::new("Overwrite server with mine"),
                        )
                        .clicked()
                    {
                        self.sync_run(SyncMode::Overwrite);
                    }
                });
            }
        } else {
            ui.add(
                egui::TextEdit::singleline(&mut self.sync_url_in)
                    .hint_text("Server URL, e.g. https://sshield-sync.you.workers.dev")
                    .desired_width(f32::INFINITY),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.sync_acct_in)
                    .hint_text("Account name (any string, same on every device)")
                    .desired_width(f32::INFINITY),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.sync_pw_in)
                    .password(true)
                    .hint_text("Master password (not stored)")
                    .desired_width(f32::INFINITY),
            );
            let ok = !self.sync_busy
                && !self.sync_url_in.trim().is_empty()
                && !self.sync_acct_in.trim().is_empty()
                && !self.sync_pw_in.is_empty();
            if ui
                .add_enabled(ok, egui::Button::new("Connect & upload this vault"))
                .clicked()
            {
                self.sync_configure();
            }
            if !self.sync_status.is_empty() {
                ui.label(&self.sync_status);
            }
            if let Some(r) = self.sync_conflict {
                ui.colored_label(c(self.theme.ansi[3]), format!("The server already has a vault (revision {r}). Connecting will not overwrite it silently - set up other devices from their lock screen."));
            }
        }
        if self.sync_busy {
            ui.spinner();
        }
    }

    fn settings_highlights(&mut self, ui: &mut egui::Ui) {
        ui.heading("Keyword highlighting");
        ui.label("Words that appear in default-coloured terminal output are recoloured.");
        let mut remove: Option<usize> = None;
        let mut changed = false;
        for (i, (kw, col)) in self.lib.settings.highlights.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                changed |= ui
                    .add(egui::TextEdit::singleline(kw).desired_width(140.0))
                    .changed();
                let mut cc = c(*col);
                if ui.color_edit_button_srgba(&mut cc).changed() {
                    *col = ((cc.r() as u32) << 16) | ((cc.g() as u32) << 8) | cc.b() as u32;
                    changed = true;
                }
                if ui.small_button("✕").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            self.lib.settings.highlights.remove(i);
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.new_highlight.0)
                    .hint_text("keyword")
                    .desired_width(140.0),
            );
            let mut cc = c(self.new_highlight.1);
            if ui.color_edit_button_srgba(&mut cc).changed() {
                self.new_highlight.1 =
                    ((cc.r() as u32) << 16) | ((cc.g() as u32) << 8) | cc.b() as u32;
            }
            if ui.button("Add").clicked() && !self.new_highlight.0.is_empty() {
                let (k, col) = (
                    std::mem::take(&mut self.new_highlight.0),
                    self.new_highlight.1,
                );
                self.lib.settings.highlights.push((k, col));
            }
        });
        let _ = changed;
    }
}

/// Remove un-modified Enter key presses from this frame's events and report whether there
/// was one. Shift/Ctrl/Alt+Enter are left in place for the focused text box.
fn take_plain_enter(events: &mut Vec<egui::Event>) -> bool {
    let mut hit = false;
    events.retain(|e| match e {
        egui::Event::Key {
            key: egui::Key::Enter,
            pressed: true,
            modifiers,
            ..
        } if !modifiers.shift && !modifiers.ctrl && !modifiers.alt && !modifiers.command => {
            hit = true;
            false
        }
        _ => true,
    });
    hit
}

/// One row of the left navigation: flat, left-aligned, with a count on the right.
fn nav_item(ui: &mut egui::Ui, theme: &Theme, label: &str, count: usize, selected: bool) -> bool {
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 30.0), egui::Sense::click());
    let bg = if selected {
        c(theme.selection).gamma_multiply(0.75)
    } else if resp.hovered() {
        c(theme.selection).gamma_multiply(0.3)
    } else {
        egui::Color32::TRANSPARENT
    };
    let p = ui.painter();
    p.rect_filled(rect, 6.0, bg);
    let fg = if selected {
        c(theme.fg)
    } else {
        c(theme.fg).gamma_multiply(0.75)
    };
    p.text(
        rect.left_center() + egui::vec2(10.0, 0.0),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(14.0),
        fg,
    );
    if count > 0 {
        p.text(
            rect.right_center() - egui::vec2(10.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            count.to_string(),
            egui::FontId::proportional(12.0),
            c(theme.fg).gamma_multiply(0.45),
        );
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// Small-caps style heading used above groups of cards.
fn section_title(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text.to_uppercase()).small().strong().weak());
    ui.add_space(2.0);
}

fn mix_dark(t: &Theme) -> egui::Color32 {
    let b = c(t.bg);
    let k = if t.dark { 0.0 } else { 255.0 };
    let m = |x: u8| (x as f32 + (k - x as f32) * 0.3) as u8;
    egui::Color32::from_rgb(m(b.r()), m(b.g()), m(b.b()))
}

/// Small markdown renderer for assistant prose: headings, bullets, `code` and **bold**.
fn render_markdown(ui: &mut egui::Ui, text: &str, theme: &Theme, accent: egui::Color32) {
    for line in text.lines() {
        let t = line.trim_end();
        if t.trim().is_empty() {
            ui.add_space(4.0);
            continue;
        }
        let (body, size, indent) = if let Some(h) = t
            .strip_prefix("### ")
            .or_else(|| t.strip_prefix("## "))
            .or_else(|| t.strip_prefix("# "))
        {
            (h.to_string(), 15.0, false)
        } else if let Some(b) = t
            .trim_start()
            .strip_prefix("- ")
            .or_else(|| t.trim_start().strip_prefix("* "))
        {
            (format!("•  {b}"), 13.5, true)
        } else {
            (t.to_string(), 13.5, false)
        };
        let heading = t.starts_with('#');
        let mut job = egui::text::LayoutJob::default();
        job.wrap.max_width = ui.available_width() - if indent { 12.0 } else { 0.0 };
        let base = if heading { accent } else { c(theme.fg) };
        let mut code = false;
        let mut bold = false;
        let mut buf = String::new();
        let flush = |job: &mut egui::text::LayoutJob, buf: &mut String, code: bool, bold: bool| {
            if buf.is_empty() {
                return;
            }
            let fmt = egui::TextFormat {
                font_id: if code {
                    egui::FontId::monospace(size - 1.0)
                } else {
                    egui::FontId::proportional(size)
                },
                color: if code {
                    accent
                } else if bold {
                    c(theme.fg)
                } else {
                    base
                },
                background: if code {
                    c(theme.selection).gamma_multiply(0.5)
                } else {
                    egui::Color32::TRANSPARENT
                },
                underline: egui::Stroke::NONE,
                ..Default::default()
            };
            job.append(buf, 0.0, fmt);
            buf.clear();
        };
        let chars: Vec<char> = body.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '`' {
                flush(&mut job, &mut buf, code, bold);
                code = !code;
                i += 1;
            } else if !code && chars[i] == '*' && chars.get(i + 1) == Some(&'*') {
                flush(&mut job, &mut buf, code, bold);
                bold = !bold;
                i += 2;
            } else {
                buf.push(chars[i]);
                i += 1;
            }
        }
        flush(&mut job, &mut buf, code, bold);
        ui.horizontal_wrapped(|ui| {
            if indent {
                ui.add_space(12.0);
            }
            ui.add(egui::Label::new(job).selectable(true));
        });
    }
}

fn describe_forward(f: &PortForward, port: u16) -> String {
    match f.kind {
        ForwardKind::Local => format!(
            "L  {}:{} → {}:{}",
            f.bind_host, port, f.dest_host, f.dest_port
        ),
        ForwardKind::Remote => format!(
            "R  {}:{} → {}:{}",
            f.bind_host, port, f.dest_host, f.dest_port
        ),
        ForwardKind::Dynamic => format!("SOCKS5  {}:{}", f.bind_host, port),
    }
}

/// Stable colour for a host's avatar circle.
fn avatar_color(name: &str) -> egui::Color32 {
    const P: [u32; 8] = [
        0x4f8cff, 0x5ad19a, 0xf5c26b, 0xb48cff, 0xff6b81, 0x4fd1e0, 0xe08a4f, 0x8bc34a,
    ];
    let h = name
        .bytes()
        .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
    c(P[(h as usize) % P.len()])
}

fn host_grid(
    ui: &mut egui::Ui,
    hosts: &[&Host],
    theme: &Theme,
    actions: &mut Vec<Action>,
    salt: &str,
) {
    let w = 300.0;
    let cols = ((ui.available_width() / (w + 34.0)).floor() as usize).max(1);
    egui::Grid::new(format!("grid-{salt}"))
        .spacing([12.0, 12.0])
        .show(ui, |ui| {
            for (i, h) in hosts.iter().enumerate() {
                let frame = egui::Frame::new()
                    .fill(c(theme.bg))
                    .stroke(egui::Stroke::new(1.0, c(theme.selection)))
                    .corner_radius(10)
                    .inner_margin(12.0);
                let r = frame.show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.horizontal(|ui| {
                            let (ar, _) = ui
                                .allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
                            ui.painter()
                                .circle_filled(ar.center(), 15.0, avatar_color(&h.label));
                            ui.painter().text(
                                ar.center(),
                                egui::Align2::CENTER_CENTER,
                                h.label
                                    .chars()
                                    .next()
                                    .map(|c| c.to_uppercase().to_string())
                                    .unwrap_or("?".into()),
                                egui::FontId::proportional(15.0),
                                egui::Color32::WHITE,
                            );
                            let title = ui.add(
                                egui::Label::new(RichText::new(&h.label).strong().size(15.0))
                                    .truncate()
                                    .selectable(false)
                                    .sense(egui::Sense::click()),
                            );
                            if title.double_clicked() {
                                actions.push(Action::Connect(h.id.clone()));
                            }
                            title.on_hover_text("Double-click to connect");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .small_button(if h.favorite { "★" } else { "☆" })
                                    .clicked()
                                {
                                    actions.push(Action::Favorite(h.id.clone()));
                                }
                            });
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("{}@{}:{}", h.username, h.hostname, h.port))
                                    .monospace()
                                    .weak(),
                            )
                            .truncate(),
                        );
                        let has_meta = !h.tags.is_empty()
                            || h.jump.is_some()
                            || h.require_vpn == Some(true)
                            || !h.forwards.is_empty();
                        if has_meta {
                            ui.horizontal(|ui| {
                                for t in h.tags.iter().take(3) {
                                    ui.label(
                                        RichText::new(format!(" {t} "))
                                            .small()
                                            .background_color(c(theme.selection)),
                                    );
                                }
                                if h.jump.is_some() {
                                    ui.small("jump");
                                }
                                if h.require_vpn == Some(true) {
                                    ui.small("vpn");
                                }
                                if !h.forwards.is_empty() {
                                    ui.small(format!("{} fwd", h.forwards.len()));
                                }
                            });
                        }
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            if ui
                                .button(RichText::new("Connect").color(c(theme.ansi[2])))
                                .clicked()
                            {
                                actions.push(Action::Connect(h.id.clone()));
                            }
                            if ui.button("SFTP").clicked() {
                                actions.push(Action::Sftp(h.id.clone()));
                            }
                            ui.menu_button("More", |ui| {
                                if ui.button("Edit").clicked() {
                                    actions.push(Action::Edit(h.id.clone()));
                                    ui.close();
                                }
                                if ui.button("Duplicate").clicked() {
                                    actions.push(Action::Duplicate(h.id.clone()));
                                    ui.close();
                                }
                                ui.separator();
                                if ui
                                    .button(RichText::new("Delete").color(c(theme.ansi[1])))
                                    .clicked()
                                {
                                    actions.push(Action::Delete(h.id.clone()));
                                    ui.close();
                                }
                            });
                        });
                    });
                });
                let _ = r;
                if (i + 1) % cols == 0 {
                    ui.end_row();
                }
            }
        });
}

/// Phone UI: the keys a touch keyboard lacks, plus a compose box that sends a whole line.
fn mobile_keys_bar(ui: &mut egui::Ui, compose: &mut String, ctrl: &mut bool, out: &mut Vec<u8>) {
    let keys: [(&str, &[u8]); 9] = [
        ("Esc", b"\x1b"),
        ("Tab", b"\t"),
        ("↑", b"\x1b[A"),
        ("↓", b"\x1b[B"),
        ("←", b"\x1b[D"),
        ("→", b"\x1b[C"),
        ("^C", b"\x03"),
        ("^D", b"\x04"),
        ("^Z", b"\x1a"),
    ];
    egui::ScrollArea::horizontal()
        .id_salt("mkeys")
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.toggle_value(ctrl, "Ctrl");
                for (label, bytes) in keys {
                    if ui.button(label).clicked() {
                        out.extend_from_slice(bytes);
                    }
                }
                for ch in ["/", "-", "|", "~", "_", ":", "*"] {
                    if ui.button(ch).clicked() {
                        out.extend_from_slice(ch.as_bytes());
                    }
                }
            });
        });
    ui.horizontal(|ui| {
        let r = ui.add(
            egui::TextEdit::singleline(compose)
                .hint_text("type here, Enter to send")
                .desired_width(ui.available_width() - 70.0),
        );
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Send").clicked() || enter {
            out.extend_from_slice(&compose_to_bytes(compose, *ctrl));
            compose.clear();
            *ctrl = false;
            r.request_focus();
        }
    });
}

/// Compose-box text -> bytes. With Ctrl armed, a single letter becomes a control character
/// (no Enter appended); otherwise the text is followed by Enter.
fn compose_to_bytes(text: &str, ctrl: bool) -> Vec<u8> {
    if ctrl {
        let mut it = text.chars();
        if let (Some(c), None) = (it.next(), it.next()) {
            if c.is_ascii_alphabetic() {
                return vec![c.to_ascii_lowercase() as u8 - b'a' + 1];
            }
        }
    }
    let mut v = text.as_bytes().to_vec();
    v.push(b'\r');
    v
}

fn fmt_dur(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}h{:02}m", s / 3600, (s / 60) % 60)
    } else {
        format!("{}m{:02}s", s / 60, s % 60)
    }
}

/// Subsequence match: every char of `needle` appears in order in `hay`.
fn fuzzy(needle: &str, hay: &str) -> bool {
    let mut it = hay.chars();
    needle.chars().all(|c| it.any(|h| h == c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_box_bytes() {
        assert_eq!(compose_to_bytes("ls -la", false), b"ls -la\r");
        assert_eq!(compose_to_bytes("c", true), vec![3]);
        assert_eq!(compose_to_bytes("ls", true), b"ls\r");
    }

    #[test]
    fn plain_enter_is_taken_but_shift_enter_is_left() {
        let key = |modifiers: egui::Modifiers| egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        // Shift+Enter stays for the text box, even though the frame's modifier state is unknown
        let mut ev = vec![key(egui::Modifiers::SHIFT)];
        assert!(!take_plain_enter(&mut ev));
        assert_eq!(ev.len(), 1);
        // plain Enter is consumed
        let mut ev = vec![egui::Event::Text("a".into()), key(egui::Modifiers::NONE)];
        assert!(take_plain_enter(&mut ev));
        assert_eq!(ev.len(), 1);
        // both in one frame: only the plain one is taken
        let mut ev = vec![key(egui::Modifiers::SHIFT), key(egui::Modifiers::NONE)];
        assert!(take_plain_enter(&mut ev));
        assert_eq!(ev.len(), 1);
    }

    #[test]
    fn fuzzy_matching() {
        assert!(fuzzy("pdb", "prod-db-01"));
        assert!(!fuzzy("dbp", "prod-db"));
        assert!(fuzzy("", "x"));
    }

    #[test]
    fn host_editor_roundtrip_and_validation() {
        let mut h = Host::new("a", "example.com", "me");
        h.auth = Auth::Password {
            password: "x".into(),
        };
        h.tags = vec!["a".into(), "b".into()];
        h.startup = vec!["cd /srv".into()];
        let ed = HostEditor::new(h.clone(), false);
        let built = ed.build().unwrap();
        assert_eq!(built.tags, h.tags);
        assert_eq!(built.startup, h.startup);
        assert_eq!(built.auth, h.auth);

        let mut bad = HostEditor::new(Host::new("", "", "u"), true);
        assert!(bad.build().is_err());
        bad.host.hostname = "h".into();
        assert_eq!(bad.build().unwrap().label, "h");
        bad.auth_kind = 2;
        assert!(bad.build().is_err(), "saved-key auth requires a key");
    }
}
