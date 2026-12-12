//! End-to-end encrypted sync: talking to the sync server and its settings panel.

use super::*;

impl App {
    /// Talk to the sync server on a worker thread. Only ciphertext ever leaves this machine.
    pub(super) fn sync_run(&mut self, mode: SyncMode) {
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

    pub(super) fn on_sync(&mut self, m: SyncMsg) {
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
    pub(super) fn sync_configure(&mut self) {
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
    pub(super) fn sync_download_new_device(&mut self) {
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

    pub(super) fn settings_sync_server(&mut self, ui: &mut egui::Ui) {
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
}
