//! Tabs and connections: opening hosts, pumping terminal output, schedules.

use super::*;

/// Automatic reconnects give up after this many failed attempts in a row.
pub(super) const MAX_RECONNECTS: u32 = 10;

/// Back-off before reconnect attempt `n` (1-based): 2s, 4s, 8s, 16s, then 30s.
pub(super) fn reconnect_delay(n: u32) -> Duration {
    Duration::from_secs((1u64 << n.min(5)).min(30))
}

impl App {
    pub(super) fn new_tab(&mut self, title: String, kind: TabKind) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab { id, title, kind });
        self.active = self.tabs.len() - 1;
        id
    }

    pub(super) fn open_host(&mut self, host: Host) {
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
            reconnect: None,
        };
        let id = self.new_tab(title, TabKind::Term(Box::new(tab)));
        self.start_connect(id, host, true);
    }

    /// Open a second session to the active terminal's host and show both side by side
    /// (or stacked).
    pub(super) fn split_new_session(&mut self, side_by_side: bool) {
        let Some(Tab {
            id,
            kind: TabKind::Term(tt),
            ..
        }) = self.tabs.get(self.active)
        else {
            return;
        };
        let (a, mut host) = (*id, tt.host.clone());
        // Attaching both panes to the same tmux session would only mirror one screen.
        host.tmux_session.clear();
        self.open_host(host);
        let b = self.tabs[self.active].id;
        self.split = Some(Split { a, b, side_by_side });
    }

    /// Start reconnects that are due (hosts with "reconnect automatically").
    pub(super) fn run_reconnects(&mut self) {
        let now = Instant::now();
        let mut due: Vec<(u64, Host)> = vec![];
        let mut next: Option<Duration> = None;
        for t in &mut self.tabs {
            if let TabKind::Term(tt) = &mut t.kind {
                if let (TermState::Closed(_), Some((when, _))) = (&tt.state, tt.reconnect) {
                    if when <= now {
                        tt.state = TermState::Connecting;
                        due.push((t.id, tt.host.clone()));
                    } else {
                        let wait = when - now;
                        next = Some(next.map_or(wait, |n| n.min(wait)));
                    }
                }
            }
        }
        for (id, host) in due {
            self.start_connect(id, host, true);
        }
        if let Some(wait) = next {
            self.ctx
                .request_repaint_after(wait.min(Duration::from_secs(1)));
        }
    }

    pub(super) fn open_sftp(&mut self, host: Host) {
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

    pub(super) fn fail_tab(&mut self, id: u64, msg: String) {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            match &mut t.kind {
                TabKind::Term(tt) => tt.state = TermState::Closed(msg),
                TabKind::Sftp(s) => s.state = SftpState::Failed(msg),
                _ => {}
            }
        }
    }

    pub(super) fn start_connect(&mut self, tab_id: u64, host: Host, want_shell: bool) {
        let size = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .and_then(|t| match &t.kind {
                TabKind::Term(t) => Some(t.term.size()),
                _ => None,
            })
            .unwrap_or((120, 30));
        if !host.protocol.is_ssh() {
            if !want_shell {
                return self.fail_tab(tab_id, "File transfer needs an SSH host.".into());
            }
            return self.start_plain(tab_id, host, size);
        }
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
                warnings.extend(conn.notes.iter().cloned());
                Ok(Box::new(SessionReady {
                    conn: Some(conn),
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

    /// Telnet and serial sessions: no SSH connection, just a byte stream to a terminal.
    fn start_plain(&mut self, tab_id: u64, host: Host, (cols, rows): (u16, u16)) {
        if let Some(TabKind::Term(t)) = self
            .tabs
            .iter_mut()
            .find(|t| t.id == tab_id)
            .map(|t| &mut t.kind)
        {
            t.via = match &host.protocol {
                Protocol::Telnet => "· Telnet (not encrypted)".into(),
                Protocol::Serial { baud, .. } => format!("· serial {baud} baud"),
                Protocol::Ssh => String::new(),
            };
        }
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        self.rt.spawn(async move {
            let opened = match &host.protocol {
                Protocol::Telnet => {
                    sshield_core::plain::open_telnet(&host.hostname, host.port, cols, rows).await
                }
                Protocol::Serial { device, baud } => {
                    sshield_core::plain::open_serial(device, *baud).await
                }
                Protocol::Ssh => Err("not a plain session".into()),
            };
            let res = opened.map(|mut sh| {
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
                Box::new(SessionReady {
                    conn: None,
                    shell: Some((sh.tx, erx)),
                    forwards: vec![],
                    warnings: vec![],
                })
            });
            let _ = tx.send(UiMsg::Session { tab: tab_id, res });
            ctx.request_repaint();
        });
    }

    pub(super) fn on_session(&mut self, tab: u64, res: Result<Box<SessionReady>, String>) {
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
            (Err(e), TabKind::Term(tt)) => {
                // a failed automatic reconnect backs off and tries again, up to a limit
                tt.reconnect = match tt.reconnect {
                    Some((_, n)) if n < MAX_RECONNECTS => {
                        Some((Instant::now() + reconnect_delay(n + 1), n + 1))
                    }
                    _ => None,
                };
                tt.state = TermState::Closed(e);
            }
            (Err(e), TabKind::Sftp(s)) => s.state = SftpState::Failed(e),
            (Ok(r), TabKind::Term(tt)) => {
                tt.banner = r.conn.as_ref().and_then(|c| c.banner.clone());
                tt.warnings = r.warnings;
                tt.forwards = r.forwards;
                tt.conn = r.conn;
                tt.reconnect = None;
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
                s.state = match r.conn {
                    Some(conn) => SftpState::Ready(Box::new(SftpTab::new(handle, ctx, conn))),
                    None => SftpState::Failed("File transfer needs an SSH host.".into()),
                };
            }
            _ => {}
        }
    }

    pub(super) fn pump_terminals(&mut self) {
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
                                // No exit status means the connection went away rather than
                                // the shell ending: that is what auto-reconnect is for.
                                if code.is_none() && tt.host.auto_reconnect {
                                    tt.reconnect = Some((Instant::now() + reconnect_delay(1), 1));
                                }
                                closed = Some(match code {
                                    Some(0) => "Session closed.".into(),
                                    None => "Connection lost.".into(),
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
                    tt.conn = None;
                }
            }
        }
    }

    pub(super) fn close_tab(&mut self, idx: usize) {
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

    pub(super) fn maybe_stop_vpn(&self) {
        let any = self
            .tabs
            .iter()
            .any(|t| matches!(&t.kind, TabKind::Term(tt) if tt.conn.is_some()));
        if !any && self.lib.settings.vpn.auto_stop {
            let v = self.vpn.clone();
            self.rt.spawn(async move { v.stop().await });
        }
    }

    pub(super) fn send_to_active(&mut self, bytes: &[u8]) {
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

    pub(super) fn send_to_all(&mut self, bytes: &[u8]) {
        for t in &self.tabs {
            if let TabKind::Term(tt) = &t.kind {
                if let Some(tx) = &tt.tx {
                    let _ = tx.send(ShellCmd::Input(bytes.to_vec()));
                }
            }
        }
    }

    pub(super) fn quick_connect(&mut self) {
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

    /// Fire due schedules (needs the app open and unlocked). Output is stored, truncated.
    pub(super) fn run_due_schedules(&mut self) {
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
}
