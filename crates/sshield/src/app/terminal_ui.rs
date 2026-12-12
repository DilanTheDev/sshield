//! Terminal tabs, shared sessions (host and guest) and the Android key bar.

use super::*;

impl App {
    /// Draw one terminal tab. `focused` = this pane receives the keyboard. Returns true when
    /// the pane was clicked (split view uses that to move focus).
    pub(super) fn terminal_body(&mut self, ui: &mut egui::Ui, idx: usize, focused: bool) -> bool {
        let tab_id = self.tabs[idx].id;
        let in_split = self.split.is_some_and(|s| s.a == tab_id || s.b == tab_id);
        let others: Vec<(u64, String)> = self
            .tabs
            .iter()
            .filter(|t| t.id != tab_id && matches!(t.kind, TabKind::Term(_)))
            .map(|t| (t.id, t.title.clone()))
            .collect();
        let recording = self.recording.as_ref().map(|r| r.len());
        let mut split_with: Option<(u64, bool)> = None;
        let mut split_new: Option<bool> = None;
        let mut unsplit = false;
        let mut toggle_rec = false;
        let mut open_containers = false;
        let mut stop_reconnect = false;
        let mut clicked = false;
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
                return false;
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
                    let pending = tt.reconnect;
                    egui::Panel::bottom(("closed_bar", tab_id)).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(c(theme.ansi[3]), &msg);
                            match pending {
                                Some((when, attempt)) => {
                                    let secs =
                                        when.saturating_duration_since(Instant::now()).as_secs()
                                            + 1;
                                    ui.label(format!(
                                        "Reconnecting in {secs}s (attempt {attempt} of {})",
                                        sessions::MAX_RECONNECTS
                                    ));
                                    if ui.button("Reconnect now").clicked() {
                                        reconnect = true;
                                    }
                                    if ui.button("Stop").clicked() {
                                        stop_reconnect = true;
                                    }
                                }
                                None => {
                                    if ui.button("Reconnect").clicked() {
                                        reconnect = true;
                                    }
                                }
                            }
                        });
                    });
                    clicked = tt.term.show(ui, &theme, &settings, false).clicked;
                }
                TermState::Ready => {
                    let is_ssh = tt.conn.is_some();
                    egui::Panel::top(("term_bar", tab_id))
                        .frame(
                            egui::Frame::NONE
                                .fill(c(theme.bg))
                                .inner_margin(egui::Margin::symmetric(8, 2)),
                        )
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if !is_ssh {
                                    ui.colored_label(c(theme.ansi[3]), tt.via.trim_start_matches("· "));
                                }
                                if is_ssh
                                    && ui
                                        .button("SFTP")
                                        .on_hover_text("Open file browser on this connection")
                                        .clicked()
                                {
                                    open_sftp = tt.conn.clone();
                                    sftp_host = Some(tt.host.clone());
                                }
                                ui.menu_button("Split", |ui| {
                                    if ui.button("Split right — new session   Ctrl+Shift+D").clicked() {
                                        split_new = Some(true);
                                        ui.close();
                                    }
                                    if ui.button("Split down — new session   Ctrl+Shift+E").clicked() {
                                        split_new = Some(false);
                                        ui.close();
                                    }
                                    if !others.is_empty() {
                                        ui.separator();
                                        ui.label("Show next to:");
                                        for (id, title) in &others {
                                            ui.horizontal(|ui| {
                                                ui.label(title);
                                                if ui.small_button("right").clicked() {
                                                    split_with = Some((*id, true));
                                                    ui.close();
                                                }
                                                if ui.small_button("below").clicked() {
                                                    split_with = Some((*id, false));
                                                    ui.close();
                                                }
                                            });
                                        }
                                    }
                                    if in_split {
                                        ui.separator();
                                        if ui.button("Close split").clicked() {
                                            unsplit = true;
                                            ui.close();
                                        }
                                    }
                                });
                                if is_ssh
                                    && ui
                                        .button("Containers")
                                        .on_hover_text("Open a shell inside a Docker / Podman container or Kubernetes pod on this server")
                                        .clicked()
                                {
                                    open_containers = true;
                                }
                                match recording {
                                    Some(n) => {
                                        if ui
                                            .button(RichText::new(format!("■ Save macro ({n})")).color(c(theme.ansi[1])))
                                            .on_hover_text("Stop recording and save the commands you ran as a snippet")
                                            .clicked()
                                        {
                                            toggle_rec = true;
                                        }
                                    }
                                    None => {
                                        if ui
                                            .button("Record")
                                            .on_hover_text("Record the commands you run from now on into a reusable snippet (macro)")
                                            .clicked()
                                        {
                                            toggle_rec = true;
                                        }
                                    }
                                }
                                if let Some(sh) = &tt.share {
                                ui.colored_label(c(theme.ansi[1]), format!("● SHARING · {} viewer(s){}{}", sh.guests, if sh.allow_input { " · input ON" } else { "" }, if sh.rejected > 0 { format!(" · ⚠ {} replayed frame(s) blocked", sh.rejected) } else { String::new() }));
                            }
                            if ui.button(if tt.share.is_some() { "Sharing…" } else { "Share" }).on_hover_text("Let another sshield user watch (and, if you allow, type in) this terminal").clicked() {
                                share_dialog = true;
                            }
                            if ui.button("Clear").clicked() {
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
                                        .button(format!("{label} ({n}) ✕"))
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
                        egui::Panel::bottom(("mobile_keys", tab_id)).show(ui, |ui| {
                            mobile_keys_bar(ui, &mut compose, &mut ctrl_armed, &mut mobile_bytes);
                        });
                    }
                    let mut out = tt.term.show(ui, &theme, &settings, focused);
                    clicked = out.clicked;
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
            if stop_reconnect {
                tt.reconnect = None;
            }
        }
        if let Some(side) = split_new {
            self.active = idx;
            self.split_new_session(side);
        }
        if let Some((other, side_by_side)) = split_with {
            self.split = Some(Split {
                a: tab_id,
                b: other,
                side_by_side,
            });
        }
        if unsplit {
            self.split = None;
        }
        if toggle_rec {
            match self.recording.take() {
                None => {
                    self.recording = Some(vec![]);
                    self.toast("Recording: the commands you run are being collected");
                }
                Some(lines) if lines.is_empty() => self.toast("Nothing was recorded"),
                Some(lines) => {
                    let n = self.lib.snippets.len() + 1;
                    let count = lines.len();
                    self.mutate(|l| {
                        l.snippets.push(Snippet {
                            id: new_id(),
                            name: format!("Macro {n}"),
                            command: lines.join("\n"),
                            tags: vec!["macro".into()],
                        })
                    });
                    self.show_snippets = true;
                    self.toast(format!("Saved {count} command(s) as snippet \"Macro {n}\""));
                }
            }
        }
        if open_containers {
            if let TabKind::Term(tt) = &self.tabs[idx].kind {
                if let Some(conn) = tt.conn.clone() {
                    self.containers = Some(ContainerPicker {
                        host: tt.host.clone(),
                        list: None,
                    });
                    let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
                    self.rt.spawn(async move {
                        let r = ssh::exec(&conn, sshield_core::containers::LIST_COMMAND)
                            .await
                            .map(|o| {
                                sshield_core::containers::parse_list(&String::from_utf8_lossy(
                                    &o.stdout,
                                ))
                            })
                            .map_err(|e| e.to_string());
                        let _ = tx.send(UiMsg::Containers(r));
                        ctx.request_repaint();
                    });
                }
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
            if let Some(rec) = &mut self.recording {
                if !l.trim().is_empty() {
                    rec.push(l.trim().to_string());
                }
            }
            // Telnet and serial logins are typed in the clear at a prompt, so a line there may
            // be a username or password: keep those out of the saved history.
            let is_ssh = match self.tabs.get(idx).map(|t| &t.kind) {
                Some(TabKind::Term(tt)) => tt.host.protocol.is_ssh(),
                _ => true,
            };
            if is_ssh {
                self.mutate(|lib| lib.push_history(&l));
            }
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
                // a manual reconnect starts the automatic back-off over
                if tt.reconnect.is_some() {
                    tt.reconnect = Some((Instant::now(), 0));
                }
                tt.host.clone()
            } else {
                return clicked;
            };
            self.start_connect(id, host, true);
        }
        clicked
    }

    /// Two terminals in one view. Clicking a pane gives it the keyboard.
    pub(super) fn split_body(&mut self, ui: &mut egui::Ui, split: Split) {
        let (Some(ia), Some(ib)) = (
            self.tabs.iter().position(|t| t.id == split.a),
            self.tabs.iter().position(|t| t.id == split.b),
        ) else {
            self.split = None;
            return;
        };
        let full = ui.available_rect_before_wrap();
        let gap = 2.0;
        let (ra, rb) = if split.side_by_side {
            let mid = full.center().x;
            (
                egui::Rect::from_min_max(full.min, egui::pos2(mid - gap / 2.0, full.max.y)),
                egui::Rect::from_min_max(egui::pos2(mid + gap / 2.0, full.min.y), full.max),
            )
        } else {
            let mid = full.center().y;
            (
                egui::Rect::from_min_max(full.min, egui::pos2(full.max.x, mid - gap / 2.0)),
                egui::Rect::from_min_max(egui::pos2(full.min.x, mid + gap / 2.0), full.max),
            )
        };
        let accent = self.pal().accent;
        let active_id = self.tabs[self.active].id;
        let mut focus: Option<u64> = None;
        for (rect, idx, id) in [(ra, ia, split.a), (rb, ib, split.b)] {
            let focused = id == active_id;
            let clicked = ui
                .scope_builder(
                    egui::UiBuilder::new().max_rect(rect).id_salt(("pane", id)),
                    |ui| {
                        ui.set_clip_rect(rect);
                        self.terminal_body(ui, idx, focused)
                    },
                )
                .inner;
            if clicked && !focused {
                focus = Some(id);
            }
            if focused {
                // thin accent line marks the pane that has the keyboard
                ui.painter().rect_filled(
                    egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 2.0)),
                    0.0,
                    accent,
                );
            }
        }
        ui.allocate_rect(full, egui::Sense::hover());
        if let Some(id) = focus {
            if let Some(i) = self.tabs.iter().position(|t| t.id == id) {
                self.active = i;
            }
        }
    }

    /// "Open a shell in a container" picker.
    pub(super) fn containers_window(&mut self, ctx: &egui::Context) {
        use sshield_core::containers::{shell_command, Runtime};
        let Some(picker) = &self.containers else {
            return;
        };
        let mut open = true;
        let mut chosen: Option<Host> = None;
        let pal = self.pal();
        egui::Window::new(format!("Containers on {}", picker.host.label))
            .open(&mut open)
            .collapsible(false)
            .default_width(560.0)
            .anchor(egui::Align2::CENTER_TOP, [0.0, 80.0])
            .show(ctx, |ui| match &picker.list {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Looking for Docker, Podman and Kubernetes…");
                    });
                }
                Some(Err(e)) => {
                    ui.colored_label(pal.danger, e);
                }
                Some(Ok(list)) if list.is_empty() => {
                    ui.label("No running containers or pods were found (or your user may not have permission to list them).");
                }
                Some(Ok(list)) => {
                    egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                        for c in list {
                            ui.horizontal(|ui| {
                                let kind = match c.runtime {
                                    Runtime::Docker => "docker",
                                    Runtime::Podman => "podman",
                                    Runtime::Kubernetes => "k8s",
                                };
                                ui::chip(ui, kind, pal.accent, pal.accent_soft);
                                let name = if c.namespace.is_empty() {
                                    c.name.clone()
                                } else {
                                    format!("{}/{}", c.namespace, c.name)
                                };
                                ui.label(RichText::new(&name).strong());
                                ui.label(RichText::new(format!("{} {}", c.image, c.status)).color(pal.muted));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if let Some(cmd) = shell_command(c) {
                                        if ui.button("Open shell").clicked() {
                                            let mut h = picker.host.clone();
                                            h.label = format!("{name} @ {}", picker.host.label);
                                            h.startup = vec![cmd];
                                            h.tmux_session.clear();
                                            h.auto_reconnect = false;
                                            h.forwards.clear();
                                            chosen = Some(h);
                                        }
                                    }
                                });
                            });
                        }
                    });
                }
            });
        if let Some(h) = chosen {
            self.containers = None;
            self.open_host(h);
        } else if !open {
            self.containers = None;
        }
    }

    // ------------------------------------------------------------- home

    /// Text currently on the active terminal's screen (for agent context).
    pub(super) fn active_screen_text(&self) -> Option<String> {
        match self.tabs.get(self.active).map(|t| &t.kind) {
            Some(TabKind::Term(tt)) => Some(tt.term.parser.screen().contents()),
            _ => None,
        }
    }

    pub(super) fn shared_body(&mut self, ui: &mut egui::Ui, idx: usize) {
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

    pub(super) fn share_windows(&mut self, ctx: &egui::Context) {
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
            egui::Window::new("Share this terminal").open(&mut open).collapsible(false).default_width(480.0).show(ctx, |ui| {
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
                .collapsible(false)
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
}

/// Phone UI: the keys a touch keyboard lacks, plus a compose box that sends a whole line.
pub(super) fn mobile_keys_bar(
    ui: &mut egui::Ui,
    compose: &mut String,
    ctrl: &mut bool,
    out: &mut Vec<u8>,
) {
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
pub(super) fn compose_to_bytes(text: &str, ctrl: bool) -> Vec<u8> {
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
