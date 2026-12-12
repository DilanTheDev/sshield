//! Window chrome: lock screen, top bar, status bar, dialogs, command palette.

use super::*;

impl App {
    pub(super) fn lock_screen(&mut self, ui: &mut egui::Ui) {
        let exists = Vault::exists(&self.vault_path());
        let p = self.pal();
        egui::CentralPanel::default().frame(egui::Frame::NONE.fill(p.chrome)).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.5 - 210.0).max(24.0));
                ui.scope(|ui| {
                    ui.set_max_width(380.0);
                    ui::card(&p).inner_margin(egui::Margin::same(28)).show(ui, |ui| {
                        ui.set_width(324.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("sshield").size(28.0).strong());
                            ui.label(RichText::new(if exists { "Unlock your vault" } else { "Create your encrypted vault" }).color(p.muted));
                        });
                        ui.add_space(16.0);
                        let mut submit = false;
                        let r = ui.add(egui::TextEdit::singleline(&mut self.pw).password(true).hint_text("Master password").desired_width(f32::INFINITY).margin(egui::Margin::symmetric(10, 8)));
                        if exists {
                            submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if ui.memory(|m| m.focused().is_none()) {
                                r.request_focus();
                            }
                        } else {
                            let r2 = ui.add(egui::TextEdit::singleline(&mut self.pw2).password(true).hint_text("Repeat master password").desired_width(f32::INFINITY).margin(egui::Margin::symmetric(10, 8)));
                            submit |= r2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            ui.label(RichText::new("Choose a long passphrase. It cannot be recovered: there is no server and no reset.").small().color(p.muted));
                        }
                        ui.add_space(6.0);
                        let label = if exists { "Unlock" } else { "Create vault" };
                        let clicked = ui.add_enabled(!self.unlocking, ui::primary(&p, label).min_size(egui::vec2(ui.available_width(), 36.0))).clicked();
                        if clicked || (submit && !self.unlocking) {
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
                            ui.add_space(4.0);
                            ui.vertical_centered(|ui| ui.spinner());
                        }
                        if !self.lock_error.is_empty() {
                            ui.add_space(4.0);
                            ui.colored_label(p.danger, &self.lock_error);
                        }
                        if !exists {
                            ui.add_space(8.0);
                            ui.collapsing("Already use sshield on another device?", |ui| {
                                ui.add(egui::TextEdit::singleline(&mut self.sync_url_in).hint_text("Sync server URL (https://…)").desired_width(f32::INFINITY));
                                ui.add(egui::TextEdit::singleline(&mut self.sync_acct_in).hint_text("Sync account name").desired_width(f32::INFINITY));
                                ui.label(RichText::new("Uses the master password typed above. The vault is decrypted only on this device.").small().color(p.muted));
                                let ok = !self.unlocking && !self.pw.is_empty() && !self.sync_url_in.trim().is_empty() && !self.sync_acct_in.trim().is_empty();
                                if ui.add_enabled(ok, egui::Button::new("Download and unlock")).clicked() {
                                    self.sync_download_new_device();
                                }
                            });
                        }
                    });
                });
                ui.add_space(12.0);
                ui.label(RichText::new("Everything is encrypted on this device with your master password.").small().color(p.faint));
            });
        });
    }

    pub(super) fn vpn_chip(&mut self, ui: &mut egui::Ui) {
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

    /// Go to a page of the home tab.
    pub(super) fn goto(&mut self, view: HomeView) {
        self.active = 0;
        self.home_view = view;
    }

    /// The app's one navigation surface: pages, open sessions, and global actions.
    pub(super) fn top_bar(&mut self, ui: &mut egui::Ui) {
        let p = self.pal();
        let on_home = self.active == 0;
        let mut close: Option<usize> = None;
        let mut activate: Option<usize> = None;
        egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(self.nav_width)
            .frame(
                egui::Frame::NONE
                    .fill(p.chrome)
                    .inner_margin(egui::Margin::symmetric(10, 12)),
            )
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(RichText::new("sshield").size(17.0).strong());
                });
                ui.add_space(10.0);
                // search / connect
                let search = ui.add_sized(
                    [ui.available_width(), 32.0],
                    egui::Button::new(
                        RichText::new("Search or connect…        Ctrl+K")
                            .color(p.faint)
                            .size(12.5),
                    )
                    .fill(p.surface)
                    .stroke(egui::Stroke::new(1.0, p.border)),
                );
                if search.clicked() {
                    self.palette = Some(String::new());
                }
                ui::section(ui, &p, "Library");
                let fwd: usize = self.lib.hosts.iter().map(|h| h.forwards.len()).sum();
                let pages = [
                    ("Hosts", HomeView::Hosts, self.lib.hosts.len()),
                    ("Keychain", HomeView::Keychain, self.lib.identities.len()),
                    ("Tunnels", HomeView::Tunnels, fwd),
                    ("History", HomeView::History, self.lib.history.len()),
                ];
                for (label, view, n) in pages {
                    let count = if n > 0 { n.to_string() } else { String::new() };
                    if ui::nav_row(
                        ui,
                        &p,
                        label,
                        &count,
                        on_home && self.home_view == view,
                        None,
                        false,
                    )
                    .0
                    {
                        self.goto(view);
                    }
                }
                ui::section(ui, &p, "Tools");
                if ui::nav_row(
                    ui,
                    &p,
                    "Snippets",
                    &self.lib.snippets.len().to_string(),
                    self.show_snippets,
                    None,
                    false,
                )
                .0
                {
                    self.show_snippets = !self.show_snippets;
                }
                let live = self.lib.schedules.iter().filter(|s| s.enabled).count();
                if ui::nav_row(
                    ui,
                    &p,
                    "Schedules",
                    &if live > 0 {
                        live.to_string()
                    } else {
                        String::new()
                    },
                    self.show_schedules,
                    None,
                    false,
                )
                .0
                {
                    self.show_schedules = !self.show_schedules;
                }
                if ui::nav_row(
                    ui,
                    &p,
                    "Agent",
                    "Ctrl+Shift+A",
                    self.show_agent,
                    None,
                    false,
                )
                .0
                {
                    self.show_agent = !self.show_agent;
                    self.agent.focus_input = self.show_agent;
                }

                // ---- bottom block (laid out bottom-up so sessions get the space in between)
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    if ui::nav_row(ui, &p, "Lock", "", false, None, false).0 {
                        self.lock();
                    }
                    if ui::nav_row(
                        ui,
                        &p,
                        "Settings",
                        "",
                        on_home && self.home_view == HomeView::Settings,
                        None,
                        false,
                    )
                    .0
                    {
                        self.goto(HomeView::Settings);
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add_space(8.0);
                        self.vpn_chip(ui);
                    });
                    ui.add_space(6.0);

                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let sessions: Vec<usize> = (1..self.tabs.len()).collect();
                        if !sessions.is_empty() {
                            ui.horizontal(|ui| {
                                ui::section(ui, &p, "Sessions");
                                let terms = self
                                    .tabs
                                    .iter()
                                    .filter(
                                        |t| matches!(&t.kind, TabKind::Term(tt) if tt.tx.is_some()),
                                    )
                                    .count();
                                if terms > 1 {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.toggle_value(
                                            &mut self.broadcast,
                                            RichText::new("Broadcast").size(11.0),
                                        )
                                        .on_hover_text("Type once, send to ALL open terminals");
                                    });
                                } else {
                                    self.broadcast = false;
                                }
                            });
                            egui::ScrollArea::vertical()
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    for i in sessions {
                                        let t = &self.tabs[i];
                                        let dot = match &t.kind {
                                            TabKind::Term(tt) => match tt.state {
                                                TermState::Ready => p.success,
                                                TermState::Connecting => p.warn,
                                                TermState::Closed(_) => p.faint,
                                            },
                                            TabKind::Sftp(_) => p.accent,
                                            _ => p.accent,
                                        };
                                        let (clicked, closed) = ui::nav_row(
                                            ui,
                                            &p,
                                            &t.title,
                                            "",
                                            i == self.active,
                                            Some(dot),
                                            true,
                                        );
                                        if clicked {
                                            activate = Some(i);
                                        }
                                        if closed {
                                            close = Some(i);
                                        }
                                    }
                                });
                        } else {
                            self.broadcast = false;
                        }
                    });
                });
            });
        if let Some(i) = activate {
            self.active = i;
        }
        if let Some(i) = close {
            self.close_tab(i);
        }
    }

    pub(super) fn status_bar(&mut self, ui: &mut egui::Ui) {
        let p = self.pal();
        egui::Panel::bottom("status")
            .frame(
                egui::Frame::NONE
                    .fill(p.chrome)
                    .inner_margin(egui::Margin::symmetric(12, 4)),
            )
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let small = |t: String| RichText::new(t).size(11.5).color(p.muted);
                    match self.tabs.get(self.active).map(|t| &t.kind) {
                        Some(TabKind::Term(tt)) => {
                            let (cols, rows) = tt.term.size();
                            ui.label(small(format!(
                                "{}@{}:{}",
                                tt.host.username, tt.host.hostname, tt.host.port
                            )));
                            if !tt.via.is_empty() {
                                ui.label(small(tt.via.clone()));
                            }
                            if !tt.forwards.is_empty() {
                                ui.label(small(format!("{} forwards", tt.forwards.len())));
                            }
                            ui.label(small(format!("{cols}×{rows}")));
                            if matches!(tt.state, TermState::Ready) {
                                ui.label(small(format!("up {}", fmt_dur(tt.started.elapsed()))));
                            }
                        }
                        _ => {
                            ui.label(small(format!("v{}", env!("CARGO_PKG_VERSION"))));
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(small("Vault encrypted".into()));
                        if !self.sync_status.is_empty() && self.sync.enabled() {
                            ui.label(small(self.sync_status.clone()));
                        }
                        if let Some(rel) = self.update.clone() {
                            let label = if self.installing {
                                "Updating…".to_string()
                            } else if cfg!(windows) && rel.installer_url.is_some() {
                                format!("Install v{} and restart", rel.version)
                            } else {
                                format!("Download v{}", rel.version)
                            };
                            if ui
                                .add_enabled(!self.installing, ui::primary(&p, &label).small())
                                .clicked()
                            {
                                self.install_update();
                            }
                        }
                    });
                });
            });
    }

    pub(super) fn tab_body(&mut self, ui: &mut egui::Ui) {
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
            1 => {
                let id = self.tabs[active].id;
                match self.split {
                    Some(sp) if sp.a == id || sp.b == id => self.split_body(ui, sp),
                    _ => {
                        self.terminal_body(ui, active, true);
                    }
                }
            }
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

    pub(super) fn dialogs(&mut self, ctx: &egui::Context) {
        self.prompt_dialog(ctx);
        self.host_editor_window(ctx);
        self.snippets_window(ctx);
        self.palette_window(ctx);
        self.schedules_window(ctx);
        self.share_windows(ctx);
        self.containers_window(ctx);
        self.tailscale_window(ctx);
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

    pub(super) fn prompt_dialog(&mut self, ctx: &egui::Context) {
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

    pub(super) fn palette_window(&mut self, ctx: &egui::Context) {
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
}
