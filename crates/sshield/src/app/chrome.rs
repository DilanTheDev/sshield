//! Window chrome: lock screen, top bar, status bar, dialogs, command palette.

use super::*;

impl App {
    pub(super) fn lock_screen(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn top_bar(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn status_bar(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn dialogs(&mut self, ctx: &egui::Context) {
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
