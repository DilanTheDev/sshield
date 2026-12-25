use crate::agent;
use crate::sftp_view::SftpTab;
use crate::term::TermView;
use crate::theme::{self, c, Theme};
use crate::ui;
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

mod agent_ui;
mod chrome;
mod home;
mod sessions;
mod settings;
mod sync_ui;
mod terminal_ui;
mod tools;

// helpers the unit tests below exercise
#[cfg(test)]
use agent_ui::take_plain_enter;
#[cfg(test)]
use terminal_ui::compose_to_bytes;

// ------------------------------------------------------------ messaging

pub struct SessionReady {
    /// None for Telnet and serial sessions.
    conn: Option<Arc<Connection>>,
    shell: Option<(UnboundedSender<ShellCmd>, Receiver<ShellEvent>)>,
    forwards: Vec<ForwardHandle>,
    warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum HomeView {
    Hosts,
    Keychain,
    History,
    Tunnels,
    Settings,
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
    Containers(Result<Vec<sshield_core::containers::Container>, String>),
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
    /// Pending automatic reconnect: (when, attempt number).
    reconnect: Option<(Instant, u32)>,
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

#[derive(Clone, PartialEq)]
enum UpdateStatus {
    Idle,
    Checking,
    UpToDate,
    Available,
    Failed(String),
}

// -------------------------------------------------------------- editors

struct HostEditor {
    host: Host,
    /// Show the saved password / passphrase in clear text (off whenever the editor opens).
    reveal: bool,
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
    /// 0 = SSH, 1 = Telnet, 2 = Serial
    proto: usize,
    serial_device: String,
    serial_baud: u32,
    pw_command: String,
}

impl HostEditor {
    fn new(host: Host, is_new: bool) -> Self {
        let (proto, serial_device, serial_baud) = match &host.protocol {
            Protocol::Ssh => (0, String::new(), 115_200),
            Protocol::Telnet => (1, String::new(), 115_200),
            Protocol::Serial { device, baud } => (2, device.clone(), *baud),
        };
        let pw_command = match &host.auth {
            Auth::Command { command } => command.clone(),
            _ => String::new(),
        };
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
            Auth::Agent => (
                4,
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ),
            Auth::Command { .. } => (
                5,
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ),
        };
        HostEditor {
            reveal: false,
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
            proto,
            serial_device,
            serial_baud,
            pw_command,
        }
    }

    fn build(&self) -> Result<Host, String> {
        let mut h = self.host.clone();
        h.protocol = match self.proto {
            1 => Protocol::Telnet,
            2 => {
                let device = self.serial_device.trim().to_string();
                if device.is_empty() {
                    return Err("Pick or type a serial device (e.g. COM3 or /dev/ttyUSB0)".into());
                }
                // serial entries have no network address; keep one for labels and search
                h.hostname = device.clone();
                Protocol::Serial {
                    device,
                    baud: self.serial_baud.max(50),
                }
            }
            _ => Protocol::Ssh,
        };
        if h.hostname.trim().is_empty() {
            return Err("Hostname is required".into());
        }
        if !h.tmux_session.is_empty() && h.tmux_command().is_none() {
            return Err("tmux session names may only use letters, digits, - and _".into());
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
            4 => Auth::Agent,
            5 if !self.pw_command.trim().is_empty() => Auth::Command {
                command: self.pw_command.trim().into(),
            },
            5 => return Err("Enter the command that prints the password".into()),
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
    /// What the last update check found, shown in Settings → About.
    update_status: UpdateStatus,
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
    settings_tab: SettingsTab,
    show_snippets: bool,
    show_schedules: bool,
    show_agent: bool,
    home_view: HomeView,
    /// Narrow layout only: whether the full-width menu is showing.
    nav_open: bool,
    nav_width: f32,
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
    cert_in: String,
    ca_pattern_in: String,
    ca_key_in: String,
    ca_error: String,
    /// Two terminal tabs shown side by side (or stacked).
    split: Option<Split>,
    /// Commands being recorded into a macro (None = not recording).
    recording: Option<Vec<String>>,
    containers: Option<ContainerPicker>,
    tailscale: Option<Result<Vec<Host>, String>>,
}

#[derive(Clone, Copy, PartialEq)]
struct Split {
    a: u64,
    b: u64,
    /// true = side by side, false = stacked
    side_by_side: bool,
}

/// "Open a shell in a container" dialog for the host of one terminal tab.
struct ContainerPicker {
    host: Host,
    /// None while loading.
    list: Option<Result<Vec<sshield_core::containers::Container>, String>>,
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
            update_status: UpdateStatus::Idle,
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
            settings_tab: SettingsTab::General,
            show_snippets: false,
            show_schedules: false,
            show_agent: false,
            home_view: HomeView::Hosts,
            nav_open: false,
            nav_width: ui::SIDEBAR_W,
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
            cert_in: String::new(),
            ca_pattern_in: String::new(),
            ca_key_in: String::new(),
            ca_error: String::new(),
            split: None,
            recording: None,
            containers: None,
            tailscale: None,
        }
    }

    /// Design-system colours for the current theme.
    fn pal(&self) -> ui::Palette {
        ui::palette(&self.theme, self.lib.settings.accent)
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

    fn check_update(&mut self, manual: bool) {
        if self.update_status == UpdateStatus::Checking {
            return;
        }
        self.update_status = UpdateStatus::Checking;
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        self.rt.spawn_blocking(move || {
            let _ = tx.send(UiMsg::Update(crate::update::check(), manual));
            ctx.request_repaint();
        });
    }

    /// Text for the install button, shared by the sidebar, status bar and About page.
    fn update_button_label(&self) -> Option<String> {
        let rel = self.update.as_ref()?;
        Some(if self.installing {
            "Downloading update…".to_string()
        } else if cfg!(windows) && rel.installer_url.is_some() {
            format!("Install v{} and restart", rel.version)
        } else {
            format!("Download v{}", rel.version)
        })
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
        self.editor = None;
        self.sync = SyncConfig::default();
        self.sync_conflict = None;
        self.sync_status.clear();
    }

    // --------------------------------------------------------- sessions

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
                    Ok(Some(rel)) => {
                        self.toast(format!("Update available: v{}", rel.version));
                        self.update_status = UpdateStatus::Available;
                        self.update = Some(rel);
                    }
                    Ok(None) => {
                        self.update_status = UpdateStatus::UpToDate;
                        if manual {
                            self.toast("sshield is up to date");
                        }
                    }
                    Err(e) => {
                        if manual {
                            self.toast(format!("Update check failed: {e}"));
                        }
                        self.update_status = UpdateStatus::Failed(e);
                    }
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
                UiMsg::Containers(r) => {
                    if let Some(c) = &mut self.containers {
                        c.list = Some(r);
                    }
                }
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
        self.run_reconnects();
        self.run_due_schedules();
        self.shortcuts(&ctx);
        // Narrow windows (phones): the sidebar becomes a full-width menu opened from a top bar.
        let narrow = ctx.content_rect().width() < 720.0
            || std::env::var_os("SSHIELD_FORCE_NARROW").is_some();
        if !narrow {
            self.nav_width = ui::SIDEBAR_W;
            self.top_bar(ui);
            self.status_bar(ui);
            self.agent_panel(ui);
        } else if self.nav_open {
            let before = (
                self.active,
                self.home_view,
                self.show_snippets,
                self.show_schedules,
                self.show_agent,
                self.palette.is_some(),
            );
            self.nav_width = ctx.content_rect().width();
            self.top_bar(ui);
            let after = (
                self.active,
                self.home_view,
                self.show_snippets,
                self.show_schedules,
                self.show_agent,
                self.palette.is_some(),
            );
            if before != after {
                self.nav_open = false;
            }
        } else {
            let p = self.pal();
            egui::Panel::top("narrow_bar")
                .frame(
                    egui::Frame::NONE
                        .fill(p.chrome)
                        .inner_margin(egui::Margin::symmetric(10, 6)),
                )
                .show_separator_line(false)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("☰  Menu").clicked() {
                            self.nav_open = true;
                        }
                        let title = self
                            .tabs
                            .get(self.active)
                            .map(|t| t.title.clone())
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(if self.active == 0 {
                                "sshield".to_string()
                            } else {
                                title
                            })
                            .strong(),
                        );
                    });
                });
            self.agent_panel(ui);
        }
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
        if ctx.input_mut(|i| i.consume_shortcut(&k(Modifiers::COMMAND | Modifiers::SHIFT, Key::D)))
        {
            self.split_new_session(true);
        }
        if ctx.input_mut(|i| i.consume_shortcut(&k(Modifiers::COMMAND | Modifiers::SHIFT, Key::E)))
        {
            self.split_new_session(false);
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
