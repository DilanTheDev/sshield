//! Settings window.

use super::*;

impl App {
    pub(super) fn settings_page(&mut self, ui: &mut egui::Ui) {
        let p = self.pal();
        let before = self.lib.settings.clone();
        ui::page_header(ui, &p, "Settings", "Saved in the encrypted vault", |_| {});
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for (t, n) in [
                (SettingsTab::General, "General"),
                (SettingsTab::Vpn, "VPN"),
                (SettingsTab::Security, "Security & Sync"),
                (SettingsTab::Highlights, "Highlights"),
                (SettingsTab::About, "About"),
            ] {
                let sel = self.settings_tab == t;
                let b =
                    egui::Button::new(RichText::new(n).color(if sel { p.text } else { p.muted }))
                        .fill(if sel {
                            p.accent_soft
                        } else {
                            egui::Color32::TRANSPARENT
                        })
                        .stroke(egui::Stroke::NONE);
                if ui.add(b).clicked() {
                    self.settings_tab = t;
                }
            }
        });
        ui.add_space(8.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(760.0);
            ui::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                match self.settings_tab {
                    SettingsTab::General => self.settings_general(ui),
                    SettingsTab::Vpn => self.settings_vpn(ui),
                    SettingsTab::Security => self.settings_security(ui),
                    SettingsTab::Highlights => self.settings_highlights(ui),
                    SettingsTab::About => {
                        ui.label(RichText::new("sshield").size(18.0).strong());
                        ui.label(RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION"))).color(p.muted));
                        ui.add_space(4.0);
                        ui.label("Free and open source (Apache-2.0). No accounts, no telemetry, no paywalls. The optional update check only contacts GitHub.");
                        ui.label(RichText::new(format!("Data directory: {}", self.data_dir.display())).color(p.muted));
                        ui.add_space(8.0);
                        ui.checkbox(&mut self.lib.settings.check_updates, "Check for updates at startup");
                        let checking = self.update_status == UpdateStatus::Checking;
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!checking, egui::Button::new("Check for updates now")).clicked() {
                                self.check_update(true);
                            }
                            if checking {
                                ui.spinner();
                            }
                        });
                        ui.add_space(4.0);
                        match self.update_status.clone() {
                            UpdateStatus::Idle => {}
                            UpdateStatus::Checking => {
                                ui.label(RichText::new("Checking GitHub for a newer version…").color(p.muted));
                            }
                            UpdateStatus::UpToDate => {
                                ui.label(RichText::new(format!("You are on the latest version ({}).", env!("CARGO_PKG_VERSION"))).color(p.muted));
                            }
                            UpdateStatus::Failed(e) => {
                                ui.label(RichText::new(format!("Update check failed: {e}")).color(p.danger));
                                ui.hyperlink_to("Open the downloads page", crate::update::RELEASES_PAGE);
                            }
                            UpdateStatus::Available => {
                                if let (Some(rel), Some(label)) = (self.update.clone(), self.update_button_label()) {
                                    ui.label(RichText::new(format!("Version {} is available.", rel.version)).strong());
                                    ui.add_space(2.0);
                                    if ui.add_enabled(!self.installing, ui::primary(&p, &label)).clicked() {
                                        self.install_update();
                                    }
                                }
                            }
                        }
                    }
                }
            });
        });
        if before != self.lib.settings {
            self.dirty = true;
            self.apply_theme();
        }
    }

    pub(super) fn settings_general(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn settings_vpn(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn settings_keys(&mut self, ui: &mut egui::Ui) {
        let p = self.pal();
        let mut delete: Option<Id> = None;
        if self.lib.identities.is_empty() {
            ui.label(
                RichText::new("No keys yet. Generate one or import an existing key below.")
                    .color(p.muted),
            );
        }
        for i in &self.lib.identities {
            let sel = self.sel_identity.as_ref() == Some(&i.id);
            let mut frame = ui::card(&p);
            if sel {
                frame = frame.stroke(egui::Stroke::new(1.0, p.accent));
            }
            frame.show(ui, |ui| {
                ui.set_width(ui.available_width().min(760.0));
                ui.horizontal(|ui| {
                    ui::avatar(ui, &i.name, 32.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(RichText::new(&i.name).strong());
                        ui.label(
                            RichText::new(if i.passphrase.is_some() {
                                "Private key · passphrase saved"
                            } else {
                                "Private key"
                            })
                            .size(12.0)
                            .color(p.muted),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button(RichText::new("Delete").color(p.danger)).clicked() {
                            delete = Some(i.id.clone());
                        }
                        if ui
                            .button(if sel { "Hide details" } else { "Details" })
                            .clicked()
                        {
                            self.sel_identity = if sel { None } else { Some(i.id.clone()) };
                        }
                    });
                });
            });
        }
        if let Some(id) = delete {
            self.mutate(|l| l.identities.retain(|i| i.id != id));
            self.sel_identity = None;
        }
        let mut cert_change: Option<(Id, Option<String>)> = None;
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
                    ui.colored_label(p.danger, format!("Cannot read key: {e}"));
                }
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Certificate").strong());
            match &i.certificate {
                Some(cert) => {
                    match ssh::describe_certificate(cert) {
                        Ok(d) => ui.label(d),
                        Err(e) => ui.colored_label(p.danger, e),
                    };
                    if ui.button("Remove certificate").clicked() {
                        cert_change = Some((i.id.clone(), None));
                    }
                }
                None => {
                    ui.label(
                        RichText::new("If your organisation signs keys with an SSH certificate authority, paste the certificate (the …-cert.pub file) here.")
                            .color(p.muted),
                    );
                    ui.add(
                        egui::TextEdit::multiline(&mut self.cert_in)
                            .desired_rows(2)
                            .desired_width(760.0_f32.min(ui.available_width()))
                            .hint_text("ssh-ed25519-cert-v01@openssh.com AAAA…")
                            .font(egui::TextStyle::Monospace),
                    );
                    if ui.button("Attach certificate").clicked() {
                        let text = self.cert_in.trim().to_string();
                        let text = if text.contains("-cert-v01@openssh.com") {
                            text
                        } else {
                            std::fs::read_to_string(&text).unwrap_or(text)
                        };
                        let checked = sshield_core::russh::keys::decode_secret_key(
                            &i.private_key,
                            i.passphrase.as_deref(),
                        )
                        .map_err(|e| e.to_string())
                        .and_then(|k| ssh::parse_user_certificate(&text, &k).map(|_| ()));
                        match checked {
                            Ok(()) => {
                                cert_change = Some((i.id.clone(), Some(text.trim().to_string())));
                                self.key_error.clear();
                            }
                            Err(e) => self.key_error = format!("Certificate not attached: {e}"),
                        }
                    }
                }
            }
        }
        if let Some((id, cert)) = cert_change {
            self.cert_in.clear();
            self.mutate(|l| {
                if let Some(i) = l.identities.iter_mut().find(|i| i.id == id) {
                    i.certificate = cert;
                }
            });
        }
        ui::section(ui, &p, "Add a key");
        ui.add(
            egui::TextEdit::singleline(&mut self.key_name)
                .hint_text("Key name")
                .desired_width(260.0)
                .margin(egui::Margin::symmetric(10, 7)),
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
                                certificate: None,
                            })
                        });
                        self.key_name.clear();
                        self.key_error.clear();
                    }
                    Err(e) => self.key_error = e.to_string(),
                }
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Or import an existing key: a path to the key file, or the key text itself",
            )
            .color(p.muted),
        );
        ui.add(
            egui::TextEdit::multiline(&mut self.key_import)
                .desired_rows(3)
                .desired_width(760.0_f32.min(ui.available_width()))
                .font(egui::TextStyle::Monospace),
        );
        ui.add(
            egui::TextEdit::singleline(&mut self.key_pass)
                .password(true)
                .hint_text("Passphrase (if the key has one)")
                .desired_width(260.0)
                .margin(egui::Margin::symmetric(10, 7)),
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
                            certificate: None,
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
        self.host_cas(ui, &p);
    }

    /// Certificate authorities trusted to vouch for servers (host certificates).
    fn host_cas(&mut self, ui: &mut egui::Ui, p: &ui::Palette) {
        ui::section(ui, p, "Trusted server certificate authorities");
        ui.label(
            RichText::new("Servers that present a host certificate signed by one of these are trusted without the usual first-connection question.")
                .color(p.muted),
        );
        let kh = self.known_hosts();
        let mut remove = None;
        for ca in ssh::cert_authorities(&kh) {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&ca.patterns).strong());
                ui.label(RichText::new(&ca.fingerprint).monospace().color(p.muted));
                if ui.button(RichText::new("Remove").color(p.danger)).clicked() {
                    remove = Some(ca.clone());
                }
            });
        }
        if let Some(ca) = remove {
            if let Err(e) = ssh::remove_cert_authority(&kh, &ca) {
                self.ca_error = e;
            }
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.ca_pattern_in)
                    .hint_text("hosts, e.g. *.example.com or *")
                    .desired_width(220.0)
                    .margin(egui::Margin::symmetric(10, 7)),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.ca_key_in)
                    .hint_text("CA public key: ssh-ed25519 AAAA…")
                    .desired_width(360.0)
                    .margin(egui::Margin::symmetric(10, 7)),
            );
            if ui.button("Trust").clicked() {
                match ssh::add_cert_authority(&kh, &self.ca_pattern_in, &self.ca_key_in) {
                    Ok(_) => {
                        self.ca_pattern_in.clear();
                        self.ca_key_in.clear();
                        self.ca_error.clear();
                    }
                    Err(e) => self.ca_error = e,
                }
            }
        });
        if !self.ca_error.is_empty() {
            ui.colored_label(p.danger, &self.ca_error);
        }
    }

    pub(super) fn settings_security(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn settings_highlights(&mut self, ui: &mut egui::Ui) {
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
                if ui.button("✕").clicked() {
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
