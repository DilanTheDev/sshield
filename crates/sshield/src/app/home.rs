//! Home tab: navigation rail, host list, history, tunnels and the host editor.

use super::*;

impl App {
    pub(super) fn export_hosts(&mut self, kind: &str, text: String) {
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
    pub(super) fn home_shell(&mut self, ui: &mut egui::Ui) {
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
    pub(super) fn history_view(&mut self, ui: &mut egui::Ui) {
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
    pub(super) fn tunnels_view(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn home(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn host_editor_window(&mut self, ctx: &egui::Context) {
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
}

/// One row of the left navigation: flat, left-aligned, with a count on the right.
pub(super) fn nav_item(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    count: usize,
    selected: bool,
) -> bool {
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
pub(super) fn section_title(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text.to_uppercase()).small().strong().weak());
    ui.add_space(2.0);
}

pub(super) fn describe_forward(f: &PortForward, port: u16) -> String {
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
pub(super) fn avatar_color(name: &str) -> egui::Color32 {
    const P: [u32; 8] = [
        0x4f8cff, 0x5ad19a, 0xf5c26b, 0xb48cff, 0xff6b81, 0x4fd1e0, 0xe08a4f, 0x8bc34a,
    ];
    let h = name
        .bytes()
        .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
    c(P[(h as usize) % P.len()])
}

pub(super) fn host_grid(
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
