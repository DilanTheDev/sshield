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
    /// The home tab: one full page at a time, chosen in the sidebar.
    pub(super) fn home_shell(&mut self, ui: &mut egui::Ui) {
        let p = self.pal();
        egui::Frame::NONE
            .fill(p.bg)
            .inner_margin(egui::Margin::symmetric(ui::PAGE_PAD, 20))
            .show(ui, |ui| match self.home_view {
                HomeView::Hosts => self.home(ui),
                HomeView::Keychain => {
                    let n = self.lib.identities.len();
                    ui::page_header(
                        ui,
                        &p,
                        "Keychain",
                        &format!(
                            "{n} key{} stored in the encrypted vault",
                            if n == 1 { "" } else { "s" }
                        ),
                        |_| {},
                    );
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.settings_keys(ui));
                }
                HomeView::History => self.history_view(ui),
                HomeView::Tunnels => self.tunnels_view(ui),
                HomeView::Settings => self.settings_page(ui),
            });
    }

    /// Every command you have run in a terminal (what autocomplete learns from).
    pub(super) fn history_view(&mut self, ui: &mut egui::Ui) {
        let p = self.pal();
        ui::page_header(
            ui,
            &p,
            "History",
            "Commands you have run. Autocomplete learns from these.",
            |_| {},
        );
        ui.add(
            egui::TextEdit::singleline(&mut self.history_q)
                .hint_text("Filter history…")
                .desired_width(360.0)
                .margin(egui::Margin::symmetric(10, 7)),
        );
        ui.add_space(6.0);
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
                            if ui.button("Delete").clicked() {
                                delete = Some(*i);
                            }
                            if ui
                                .button("{ } Save")
                                .on_hover_text("Save as snippet")
                                .clicked()
                            {
                                save = Some(cmd.clone());
                            }
                            if ui.button("Copy").clicked() {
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
        let p = self.pal();
        ui::page_header(ui, &p, "Tunnels", "Port forwards start when you connect to a host that has them. Edit a host to change them.", |_| {});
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
        ui::section(ui, &p, &format!("Live now  ·  {}", live.len()));
        if live.is_empty() {
            ui.label(
                RichText::new(
                    "No active tunnels. Connect to a host that has forwards to start them.",
                )
                .color(p.muted),
            );
        } else {
            ui::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width().min(760.0));
                for l in &live {
                    ui.horizontal(|ui| {
                        ui::dot(ui, p.success);
                        ui.label(RichText::new(l).monospace());
                    });
                }
            });
        }
        ui.add_space(10.0);
        ui::section(ui, &p, "Saved on hosts");
        let mut connect: Option<Host> = None;
        let mut any = false;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for h in self.lib.hosts.iter().filter(|h| !h.forwards.is_empty()) {
                    any = true;
                    ui::card(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width().min(760.0));
                        ui.horizontal(|ui| {
                            ui::avatar(ui, &h.label, 32.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(RichText::new(&h.label).strong());
                                for f in &h.forwards {
                                    ui.label(
                                        RichText::new(describe_forward(f, f.bind_port))
                                            .monospace()
                                            .size(12.0)
                                            .color(p.muted),
                                    );
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(ui::primary(&p, "Connect"))
                                    .on_hover_text("Connect and start these tunnels")
                                    .clicked()
                                {
                                    connect = Some(h.clone());
                                }
                            });
                        });
                    });
                }
                if !any {
                    ui.label(
                        RichText::new(
                            "No host has port forwards yet. Add one in a host's Edit window.",
                        )
                        .color(p.muted),
                    );
                }
            });
        if let Some(h) = connect {
            self.open_host(h);
        }
    }

    pub(super) fn home(&mut self, ui: &mut egui::Ui) {
        let p = self.pal();
        let mut actions: Vec<Action> = vec![];
        let n = self.lib.hosts.len();
        let mut new_host = false;
        let mut import = false;
        let mut export: Option<&str> = None;
        ui::page_header(
            ui,
            &p,
            "Hosts",
            &format!("{n} saved host{}", if n == 1 { "" } else { "s" }),
            |ui| {
                if ui.add(ui::primary(&p, "New host")).clicked() {
                    new_host = true;
                }
                ui.menu_button("Import / Export", |ui| {
                    if ui.button("Import from ~/.ssh/config").clicked() {
                        import = true;
                        ui.close();
                    }
                    if !cfg!(target_os = "android")
                        && ui
                            .button("Import from Tailscale…")
                            .on_hover_text("Adds the machines in your tailnet as hosts")
                            .clicked()
                    {
                        let user = std::env::var("USER")
                            .or_else(|_| std::env::var("USERNAME"))
                            .unwrap_or_else(|_| "root".into());
                        self.tailscale = Some(
                            sshield_core::tailscale::local_status()
                                .and_then(|j| sshield_core::tailscale::parse_status(&j, &user)),
                        );
                        ui.close();
                    }
                    ui.separator();
                    ui.label(
                        RichText::new("Passwords are never exported")
                            .small()
                            .color(p.muted),
                    );
                    if ui.button("Export as JSON").clicked() {
                        export = Some("json");
                        ui.close();
                    }
                    if ui.button("Export as OpenSSH config").clicked() {
                        export = Some("ssh_config");
                        ui.close();
                    }
                    if ui.button("Copy JSON to clipboard").clicked() {
                        export = Some("clipboard");
                        ui.close();
                    }
                });
            },
        );
        ui.horizontal(|ui| {
            let w = ((ui.available_width() - ui::GAP) / 2.0).min(360.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Search hosts, tags, groups…")
                    .desired_width(w)
                    .margin(egui::Margin::symmetric(10, 7)),
            );
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.quick)
                    .hint_text("Quick connect: user@host[:port]  ⏎")
                    .desired_width(w)
                    .margin(egui::Margin::symmetric(10, 7)),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.quick_connect();
            }
        });
        if new_host {
            let h = Host::new(
                "",
                "",
                &std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_default(),
            );
            self.editor = Some(HostEditor::new(h, true));
        }
        match export {
            Some("json") => self.export_hosts("json", export::hosts_json(&self.lib)),
            Some("ssh_config") => self.export_hosts("ssh_config", export::ssh_config(&self.lib)),
            Some(_) => {
                ui.ctx().copy_text(export::hosts_json(&self.lib));
                self.toast("Hosts copied to clipboard");
            }
            None => {}
        }
        if import {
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
            ui::empty_state(
                ui,
                &p,
                "No hosts yet",
                "Add one with New host, type user@host above, or import your ~/.ssh/config.",
            );
        } else if hosts.is_empty() {
            ui::empty_state(ui, &p, "No matches", "Nothing matches that search.");
        }
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut groups: Vec<String> = hosts.iter().map(|h| h.group.clone()).collect();
                groups.sort();
                groups.dedup();
                for g in groups {
                    let mut list: Vec<&Host> = hosts.iter().filter(|h| h.group == g).collect();
                    // favourites first, then most recently used, then by name
                    list.sort_by(|a, b| {
                        b.favorite
                            .cmp(&a.favorite)
                            .then(b.last_connected.cmp(&a.last_connected))
                            .then(a.label.to_lowercase().cmp(&b.label.to_lowercase()))
                    });
                    let title = if g.is_empty() {
                        "Ungrouped".to_string()
                    } else {
                        g.clone()
                    };
                    ui::section(ui, &p, &format!("{title}  ·  {}", list.len()));
                    host_grid(ui, &list, &p, &mut actions, &format!("g-{g}"));
                    ui.add_space(12.0);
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

    /// Result of "Import from Tailscale": pick up the machines that are not hosts yet.
    pub(super) fn tailscale_window(&mut self, ctx: &egui::Context) {
        let Some(result) = &self.tailscale else {
            return;
        };
        let pal = self.pal();
        let fresh: Vec<Host> = match result {
            Ok(found) => found
                .iter()
                .filter(|h| !self.lib.hosts.iter().any(|x| x.hostname == h.hostname))
                .cloned()
                .collect(),
            Err(_) => vec![],
        };
        let mut open = true;
        let mut add = false;
        egui::Window::new("Import from Tailscale")
            .open(&mut open)
            .collapsible(false)
            .default_width(460.0)
            .show(ctx, |ui| match result {
                Err(e) => {
                    ui.colored_label(pal.danger, e);
                }
                Ok(found) if fresh.is_empty() => {
                    ui.label(format!(
                        "All {} machine(s) in your tailnet are already in your hosts.",
                        found.len()
                    ));
                }
                Ok(_) => {
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        for h in &fresh {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&h.label).strong());
                                ui.label(RichText::new(&h.hostname).color(pal.muted));
                                ui.label(RichText::new(h.tags.join(" · ")).color(pal.muted));
                            });
                        }
                    });
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("They are added to a \"Tailscale\" group with your local user name; edit a host to change the user or login method.")
                            .color(pal.muted),
                    );
                    if ui
                        .add(ui::primary(&pal, &format!("Add {} host(s)", fresh.len())))
                        .clicked()
                    {
                        add = true;
                    }
                }
            });
        if add {
            let n = fresh.len();
            self.mutate(|l| l.hosts.extend(fresh));
            self.toast(format!("Imported {n} hosts from Tailscale"));
            self.tailscale = None;
        } else if !open {
            self.tailscale = None;
        }
    }

    pub(super) fn host_editor_window(&mut self, ctx: &egui::Context) {
        let pal = self.pal();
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
        egui::Window::new(if ed.is_new { "New host" } else { "Edit host" })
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
                                ui.label("Type");
                                ui.horizontal(|ui| {
                                    ui.selectable_value(&mut ed.proto, 0, "SSH");
                                    if ui
                                        .selectable_value(&mut ed.proto, 1, "Telnet")
                                        .on_hover_text("Unencrypted. For network gear and legacy systems.")
                                        .clicked()
                                        && ed.host.port == 22
                                    {
                                        ed.host.port = 23;
                                    }
                                    if !cfg!(target_os = "android") {
                                        ui.selectable_value(&mut ed.proto, 2, "Serial")
                                            .on_hover_text("A console cable plugged into this computer.");
                                    }
                                });
                                ui.end_row();
                                if ed.proto == 2 {
                                    ui.label("Device");
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut ed.serial_device)
                                                .hint_text(if cfg!(windows) {
                                                    "COM3"
                                                } else {
                                                    "/dev/ttyUSB0"
                                                })
                                                .desired_width(180.0),
                                        );
                                        egui::ComboBox::from_id_salt("serial_ports")
                                            .selected_text("Detected…")
                                            .show_ui(ui, |ui| {
                                                let ports = sshield_core::plain::serial_ports();
                                                if ports.is_empty() {
                                                    ui.label("No serial ports found");
                                                }
                                                for p in ports {
                                                    if ui.selectable_label(false, &p).clicked() {
                                                        ed.serial_device = p;
                                                    }
                                                }
                                            });
                                    });
                                    ui.end_row();
                                    ui.label("Speed (baud)");
                                    egui::ComboBox::from_id_salt("baud")
                                        .selected_text(ed.serial_baud.to_string())
                                        .show_ui(ui, |ui| {
                                            for b in [9600u32, 19200, 38400, 57600, 115_200, 230_400, 460_800, 921_600] {
                                                ui.selectable_value(&mut ed.serial_baud, b, b.to_string());
                                            }
                                        });
                                    ui.end_row();
                                } else {
                                    ui.label("Hostname / IP");
                                    ui.text_edit_singleline(&mut ed.host.hostname);
                                    ui.end_row();
                                    ui.label("Port");
                                    ui.add(egui::DragValue::new(&mut ed.host.port).range(1..=65535));
                                    ui.end_row();
                                }
                                if ed.proto == 0 {
                                ui.label("Username");
                                ui.text_edit_singleline(&mut ed.host.username);
                                ui.end_row();
                                ui.label("Authentication");
                                {
                                    let names = [
                                        "Ask every time",
                                        "Password",
                                        "Saved key (Keychain)",
                                        "Key file",
                                        "SSH agent / security key",
                                        "Password from a command",
                                    ];
                                    egui::ComboBox::from_id_salt("auth_kind")
                                        .width(220.0)
                                        .selected_text(names[ed.auth_kind.min(5)])
                                        .show_ui(ui, |ui| {
                                            for (i, n) in names.iter().enumerate() {
                                                ui.selectable_value(&mut ed.auth_kind, i, *n);
                                            }
                                        });
                                }
                                ui.end_row();
                                match ed.auth_kind {
                                    1 => {
                                        ui.label("Password");
                                        ui::secret_field(
                                            ui,
                                            &mut ed.password,
                                            &mut ed.reveal,
                                            "",
                                            220.0,
                                            true,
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
                                        ui::secret_field(
                                            ui,
                                            &mut ed.keypass,
                                            &mut ed.reveal,
                                            "",
                                            220.0,
                                            true,
                                        );
                                        ui.end_row();
                                    }
                                    4 => {
                                        ui.label("");
                                        ui.small("Uses the SSH agent on this computer: hardware security keys (FIDO2 / YubiKey)\nand password-manager agents (1Password, Bitwarden). Touch your key when it blinks.");
                                        ui.end_row();
                                    }
                                    5 => {
                                        ui.label("Password command");
                                        ui.add(
                                            egui::TextEdit::singleline(&mut ed.pw_command)
                                                .hint_text("op read op://Servers/web1/password")
                                                .font(egui::TextStyle::Monospace),
                                        );
                                        ui.end_row();
                                        ui.label("");
                                        ui.small("Runs on this computer at connect time; the first line it prints is used as the password. Examples: bw get password web1 · keepassxc-cli show -sa password db.kdbx web1");
                                        ui.end_row();
                                    }
                                    _ => {}
                                }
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
                                if ed.proto == 0 {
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
                                }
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
                                if ed.proto == 0 {
                                ui.label("Keep-alive (s)");
                                ui.add(
                                    egui::DragValue::new(&mut ed.host.keepalive_secs)
                                        .range(0..=600),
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
                                ui.label("Stay connected");
                                ui.vertical(|ui| {
                                    ui.checkbox(&mut ed.host.auto_reconnect, "Reconnect automatically when the connection drops");
                                    ui.horizontal(|ui| {
                                        ui.label("tmux session");
                                        ui.add(
                                            egui::TextEdit::singleline(&mut ed.host.tmux_session)
                                                .hint_text("off")
                                                .desired_width(120.0),
                                        )
                                        .on_hover_text("Attach to (or create) this tmux session on login, so running work survives disconnects. Needs tmux on the server.");
                                    });
                                });
                                ui.end_row();
                                ui.label("Forwarding");
                                ui.vertical(|ui| {
                                    ui.checkbox(&mut ed.host.forward_agent, "Agent forwarding (-A)")
                                        .on_hover_text("Lets this server use your keys for onward connections while you are connected. Only enable for servers you trust: its administrators can use your keys during that time.");
                                    ui.checkbox(&mut ed.host.forward_x11, "X11 forwarding (-X)")
                                        .on_hover_text("Shows graphical programs from the server on this computer. Needs an X server here (built in on Linux; VcXsrv or X410 on Windows).");
                                });
                                ui.end_row();
                                }
                                ui.label("Notes");
                                ui.add(
                                    egui::TextEdit::multiline(&mut ed.host.notes).desired_rows(2),
                                );
                                ui.end_row();
                            });
                        if ed.proto == 0 {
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
                                    egui::TextEdit::singleline(&mut f.bind_host)
                                        .desired_width(80.0),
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
                                if ui.button("✕").clicked() {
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
                        }
                    });
                if !ed.error.is_empty() {
                    ui.colored_label(egui::Color32::LIGHT_RED, &ed.error);
                }
                ui.horizontal(|ui| {
                    if ui.add(ui::primary(&pal, "Save")).clicked() {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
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

pub(super) fn host_grid(
    ui: &mut egui::Ui,
    hosts: &[&Host],
    p: &ui::Palette,
    actions: &mut Vec<Action>,
    salt: &str,
) {
    let gap = 12.0;
    let avail = ui.available_width();
    let cols = ((avail + gap) / (300.0 + gap)).floor().max(1.0) as usize;
    let w = ((avail - gap * (cols as f32 - 1.0)) / cols as f32).min(420.0) - 30.0;
    egui::Grid::new(format!("grid-{salt}"))
        .spacing([gap, gap])
        .show(ui, |ui| {
            for (i, h) in hosts.iter().enumerate() {
                let id = ui.make_persistent_id(("card", salt, &h.id));
                let hovered = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
                let mut frame = ui::card(p);
                if hovered {
                    frame = frame
                        .fill(p.raised)
                        .stroke(egui::Stroke::new(1.0, p.accent.gamma_multiply(0.6)));
                }
                let r = frame.show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.horizontal(|ui| {
                            ui::avatar(ui, &h.label, 36.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.add(
                                    egui::Label::new(RichText::new(&h.label).strong().size(14.5))
                                        .truncate()
                                        .selectable(false),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(h.address())
                                            .monospace()
                                            .size(11.5)
                                            .color(p.muted),
                                    )
                                    .truncate()
                                    .selectable(false),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                                let star = if h.favorite { "★" } else { "☆" };
                                let col = if h.favorite { p.warn } else { p.faint };
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new(star).color(col))
                                            .frame(false),
                                    )
                                    .on_hover_text("Favourite")
                                    .clicked()
                                {
                                    actions.push(Action::Favorite(h.id.clone()));
                                }
                            });
                        });
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            for t in h.tags.iter().take(3) {
                                ui::chip(ui, t, p.muted, p.border);
                            }
                            if h.jump.is_some() {
                                ui::chip(ui, "jump", p.accent, p.accent_soft);
                            }
                            if h.require_vpn == Some(true) {
                                ui::chip(ui, "vpn", p.success, p.success.gamma_multiply(0.18));
                            }
                            if !h.forwards.is_empty() {
                                ui::chip(
                                    ui,
                                    &format!(
                                        "{} tunnel{}",
                                        h.forwards.len(),
                                        if h.forwards.len() == 1 { "" } else { "s" }
                                    ),
                                    p.accent,
                                    p.accent_soft,
                                );
                            }
                            if h.tags.is_empty()
                                && h.jump.is_none()
                                && h.require_vpn != Some(true)
                                && h.forwards.is_empty()
                            {
                                ui.add_space(18.0);
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.add(ui::primary(p, "Connect")).clicked() {
                                actions.push(Action::Connect(h.id.clone()));
                            }
                            if h.protocol.is_ssh() && ui.button("SFTP").clicked() {
                                actions.push(Action::Sftp(h.id.clone()));
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.menu_button(RichText::new("•••").color(p.muted), |ui| {
                                    if ui.button("Edit").clicked() {
                                        actions.push(Action::Edit(h.id.clone()));
                                        ui.close();
                                    }
                                    if ui.button("Duplicate").clicked() {
                                        actions.push(Action::Duplicate(h.id.clone()));
                                        ui.close();
                                    }
                                    ui.separator();
                                    if ui.button(RichText::new("Delete").color(p.danger)).clicked()
                                    {
                                        actions.push(Action::Delete(h.id.clone()));
                                        ui.close();
                                    }
                                });
                            });
                        });
                    });
                });
                let over = r.response.contains_pointer();
                ui.ctx().data_mut(|d| d.insert_temp(id, over));
                if (i + 1) % cols == 0 {
                    ui.end_row();
                }
            }
        });
}
