//! Snippets and schedules windows.

use super::*;

impl App {
    pub(super) fn schedules_window(&mut self, ctx: &egui::Context) {
        if !self.show_schedules {
            return;
        }
        let mut open = true;
        egui::Window::new("Schedules").open(&mut open).collapsible(false).default_width(600.0).default_pos([260.0, 70.0]).show(ctx, |ui| {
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
                        if ui.button(if s.enabled { "Pause" } else { "Enable" }).clicked() {
                            toggle = Some(i);
                        }
                        if ui.button("✕").clicked() {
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

    pub(super) fn snippets_window(&mut self, ctx: &egui::Context) {
        if !self.show_snippets {
            return;
        }
        let mut open = true;
        let mut run: Option<(String, bool)> = None;
        let mut delete: Option<Id> = None;
        let mut add = false;
        egui::Window::new("Snippets").open(&mut open).collapsible(false).default_width(560.0).default_pos([260.0, 70.0]).show(ctx, |ui| {
            ui.small("Reusable commands. “Run” types into the active terminal; “All” sends to every open terminal (multi-exec).");
            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                for s in &self.lib.snippets {
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Delete").clicked() {
                                delete = Some(s.id.clone());
                            }
                            if ui.button("All").clicked() {
                                run = Some((s.command.clone(), true));
                            }
                            if ui.button("Run").clicked() {
                                run = Some((s.command.clone(), false));
                            }
                            // what is left of the row goes to the name and the command
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.label(RichText::new(&s.name).strong());
                                ui.add(egui::Label::new(RichText::new(&s.command).monospace().weak()).truncate());
                            });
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
}
