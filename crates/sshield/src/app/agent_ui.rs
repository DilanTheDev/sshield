//! The docked agent sidebar (Claude Code / Codex).

use super::*;

impl App {
    /// Last lines of the active terminal's screen, for agent context.
    pub(super) fn agent_screen_context(&self) -> Option<String> {
        let text = self.active_screen_text()?;
        let lines: Vec<&str> = text.lines().map(|l| l.trim_end()).collect();
        let end = lines
            .iter()
            .rposition(|l| !l.is_empty())
            .map(|i| i + 1)
            .unwrap_or(0);
        let start = end.saturating_sub(60);
        let out = lines[start..end].join("\n");
        (!out.trim().is_empty()).then_some(out)
    }

    pub(super) fn agent_event(&mut self, ev: agent::Event) {
        match ev {
            agent::Event::Session(id) => self.agent.session = Some(id),
            agent::Event::Text(t) => match self.agent.msgs.last_mut() {
                Some(m) if !m.user && !m.error => m.text.push_str(&t),
                _ => self.agent.msgs.push(ChatMsg {
                    user: false,
                    error: false,
                    text: t,
                    note: String::new(),
                }),
            },
            agent::Event::Done { error } => {
                self.agent.running = None;
                if let Some(e) = error {
                    if e == "Stopped" {
                        if let Some(m) = self.agent.msgs.last_mut().filter(|m| !m.user) {
                            m.text.push_str("\n\n*(stopped)*");
                        }
                    } else {
                        self.agent.msgs.push(ChatMsg {
                            user: false,
                            error: true,
                            text: e,
                            note: String::new(),
                        });
                    }
                }
            }
        }
    }

    /// `attach_screen`: also send the visible terminal screen with this one message.
    pub(super) fn agent_send(&mut self, text: String, attach_screen: bool) {
        let text = text.trim().to_string();
        if text.is_empty() || self.agent.running.is_some() {
            return;
        }
        let mut note = vec![];
        let mut prompt = String::new();
        let host = match self.tabs.get(self.active).map(|t| &t.kind) {
            Some(TabKind::Term(tt)) => Some(tt.host.label.clone()),
            _ => None,
        };
        if let Some(sel) = self.agent.selection.take() {
            let sel = agent::cap_context(&sel, agent::MAX_CONTEXT_CHARS);
            prompt.push_str(&format!(
                "Selected text from the terminal:\n```\n{sel}\n```\n\n"
            ));
            note.push(format!("selection ({} chars)", sel.chars().count()));
        }
        if attach_screen || self.agent.ctx_screen {
            if let Some(scr) = self.agent_screen_context() {
                let scr = agent::cap_context(&scr, agent::MAX_CONTEXT_CHARS);
                let lines = scr.lines().count();
                prompt.push_str(&format!(
                    "Current terminal screen{}:\n```\n{scr}\n```\n\n",
                    host.as_deref()
                        .map(|h| format!(" ({})", agent::safe_label(h)))
                        .unwrap_or_default()
                ));
                note.push(format!("terminal screen ({lines} lines)"));
            }
        }
        prompt.push_str(&text);
        self.agent.msgs.push(ChatMsg {
            user: true,
            error: false,
            text,
            note: if note.is_empty() {
                String::new()
            } else {
                format!(
                    "Sent to {}: {}",
                    self.agent.provider.name(),
                    note.join(" + ")
                )
            },
        });
        self.agent.turn += 1;
        let (turn_id, tx, ctx) = (self.agent.turn, self.tx.clone(), self.ctx.clone());
        let t = agent::Turn {
            provider: self.agent.provider,
            prompt,
            host,
            session: self.agent.session.clone(),
        };
        match agent::spawn(t, move |ev| {
            let _ = tx.send(UiMsg::Agent(turn_id, ev));
            ctx.request_repaint();
        }) {
            Ok(run) => self.agent.running = Some(run),
            Err(e) => self.agent.msgs.push(ChatMsg {
                user: false,
                error: true,
                text: e,
                note: String::new(),
            }),
        }
    }

    /// Put a command from the agent into the active terminal (optionally pressing Enter).
    pub(super) fn agent_to_terminal(&mut self, code: &str, run: bool) {
        let (ready, bracketed) = match self.tabs.get(self.active).map(|t| &t.kind) {
            Some(TabKind::Term(tt)) if tt.tx.is_some() => {
                (true, tt.term.parser.screen().bracketed_paste())
            }
            _ => (false, false),
        };
        if !ready {
            self.toast("Open a connected terminal tab first");
            return;
        }
        // Never trust model output with a PTY: strip control bytes (ESC sequences, an embedded
        // bracketed-paste terminator, ^C...) so what runs is exactly the text shown in the block.
        let code = agent::sanitize_for_terminal(code);
        let code = code.trim_end();
        if code.is_empty() {
            self.toast("Nothing to insert");
            return;
        }
        let multi = code.contains('\n');
        let mut bytes = vec![];
        if multi && bracketed {
            bytes.extend_from_slice(b"\x1b[200~");
            bytes.extend_from_slice(code.as_bytes());
            bytes.extend_from_slice(b"\x1b[201~");
        } else if multi && !run {
            self.toast("That's several lines: use Run, or Copy and paste it");
            return;
        } else {
            bytes.extend_from_slice(code.replace('\n', "\r").as_bytes());
        }
        if run {
            bytes.push(b'\r');
        }
        self.send_to_active(&bytes);
    }

    pub(super) fn agent_panel(&mut self, ui: &mut egui::Ui) {
        if !self.show_agent {
            return;
        }
        if !self.agent.detect_started && !cfg!(target_os = "android") {
            self.agent.detect_started = true;
            self.agent.installed = None;
            let (p, tx, ctx) = (self.agent.provider, self.tx.clone(), self.ctx.clone());
            self.rt.spawn_blocking(move || {
                let _ = tx.send(UiMsg::AgentDetected(p, agent::detect(p)));
                ctx.request_repaint();
            });
        }
        let theme = self.theme.clone();
        let accent = c(self.lib.settings.accent);
        let mut close = false;
        let mut new_chat = false;
        // (text, attach the terminal screen to this message)
        let mut send: Option<(String, bool)> = None;
        let mut stop = false;
        let mut to_term: Vec<(String, bool)> = vec![];
        let mut switch_to: Option<agent::Provider> = None;
        let mut recheck = false;
        egui::Panel::right("agent_panel")
            .resizable(true)
            .default_size(400.0)
            .size_range(300.0..=900.0)
            .frame(egui::Frame::NONE.fill(c(theme.bg)).inner_margin(egui::Margin::symmetric(10, 8)))
            .show(ui, |ui| {
                // ---- header
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Agent").strong().size(16.0));
                    egui::ComboBox::from_id_salt("agent_provider").selected_text(self.agent.provider.name()).show_ui(ui, |ui| {
                        for p in [agent::Provider::Claude, agent::Provider::Codex] {
                            if ui.selectable_label(self.agent.provider == p, p.name()).clicked() {
                                switch_to = Some(p);
                            }
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("✕").on_hover_text("Close (Ctrl+Shift+A)").clicked() {
                            close = true;
                        }
                        if ui.small_button("New chat").clicked() {
                            new_chat = true;
                        }
                    });
                });
                if cfg!(target_os = "android") {
                    ui.add_space(8.0);
                    ui.label("The agent needs the Claude Code or Codex command-line tool, which is not available on Android.");
                    return;
                }
                match &self.agent.installed {
                    None => {
                        ui.small("Checking for the command-line tool…");
                    }
                    Some(None) => {
                        ui.colored_label(c(theme.ansi[1]), format!("`{}` was not found on this PC.", self.agent.provider.bin()));
                        ui.small(self.agent.provider.install_hint());
                        if ui.small_button("Check again").clicked() {
                            recheck = true;
                        }
                    }
                    Some(Some(v)) => {
                        ui.small(format!("{} · uses your own login · tools off (advice only)", v));
                    }
                }
                let usable = matches!(self.agent.installed, Some(Some(_)));
                // ---- context + quick actions
                ui.horizontal_wrapped(|ui| {
                    let in_term = matches!(self.tabs.get(self.active).map(|t| &t.kind), Some(TabKind::Term(_)));
                    ui.add_enabled(in_term, egui::Checkbox::new(&mut self.agent.ctx_screen, "Attach terminal screen to every message"))
                        .on_hover_text("Off by default: anything visible in the terminal (including secrets) would be sent to the AI provider with each message.");
                    if let Some(sel) = self.agent.selection.clone() {
                        if ui.small_button(format!("Selection ({} chars) ✕", sel.chars().count())).clicked() {
                            self.agent.selection = None;
                        }
                    }
                });
                ui.label(RichText::new(format!("Text you attach is sent to {} through its CLI. The buttons below attach the current screen once.", self.agent.provider.name())).small().weak());
                if usable && self.agent.running.is_none() {
                    ui.horizontal_wrapped(|ui| {
                        for (label, q) in [
                            ("Explain screen", "Explain what is on my terminal screen in plain words."),
                            ("What went wrong?", "Something failed in my terminal. What went wrong and how do I fix it?"),
                            ("Next command?", "Based on my terminal, what command should I run next?"),
                        ] {
                            if ui.small_button(label).on_hover_text("Sends the visible terminal screen with this question").clicked() {
                                send = Some((q.to_string(), true));
                            }
                        }
                    });
                }
                ui.separator();
                // ---- input at the bottom, transcript fills the rest
                egui::Panel::bottom("agent_input_panel").frame(egui::Frame::NONE).show_separator_line(false).show(ui, |ui| {
                    let id = ui.make_persistent_id("agent_input");
                    let had_focus = ui.memory(|m| m.has_focus(id));
                    // Enter sends; Shift+Enter (and Enter while the agent is still answering) is left
                    // to the text box so it inserts a new line. The check uses each key event's own
                    // modifiers: the frame-level modifier state can already say "Shift released".
                    let busy = self.agent.running.is_some();
                    let enter = had_focus
                        && usable
                        && !busy
                        && ui.input_mut(|i| take_plain_enter(&mut i.events));
                    let te = ui.add(
                        egui::TextEdit::multiline(&mut self.agent.input)
                            .id(id)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .hint_text("Ask about this terminal…  Enter sends, Shift+Enter adds a line"),
                    );
                    if self.agent.focus_input {
                        te.request_focus();
                        self.agent.focus_input = false;
                    }
                    if enter && !self.agent.input.trim().is_empty() {
                        send = Some((std::mem::take(&mut self.agent.input), false));
                        te.request_focus();
                    }
                    ui.horizontal(|ui| {
                        if self.agent.running.is_some() {
                            if ui.button("Stop").clicked() {
                                stop = true;
                            }
                            ui.spinner();
                        } else if ui.add_enabled(usable && !self.agent.input.trim().is_empty(), egui::Button::new("Send")).clicked() {
                            send = Some((std::mem::take(&mut self.agent.input), false));
                        }
                    });
                });
                ui.add_space(4.0);
                    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                        if self.agent.msgs.is_empty() {
                            ui.add_space(12.0);
                            ui.label(RichText::new("Ask anything about what you're doing on the server.").weak());
                            ui.label(RichText::new("Nothing from your terminal is shared unless you attach it: use the buttons above, tick the box, or select text and right-click → Ask agent.").weak().small());
                        }
                        let last = self.agent.msgs.len().saturating_sub(1);
                        for (i, m) in self.agent.msgs.iter().enumerate() {
                            if m.user {
                                egui::Frame::new().fill(c(theme.selection).gamma_multiply(0.6)).corner_radius(8).inner_margin(8.0).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.add(egui::Label::new(&m.text).selectable(true));
                                    if !m.note.is_empty() {
                                        ui.label(RichText::new(&m.note).small().weak());
                                    }
                                });
                            } else if m.error {
                                ui.colored_label(c(theme.ansi[1]), format!("⚠ {}", m.text));
                            } else {
                                let streaming = self.agent.running.is_some() && i == last;
                                let blocks = agent::parse_blocks(&m.text);
                                for (bi, b) in blocks.iter().enumerate() {
                                    match b {
                                        agent::Block::Text(t) => render_markdown(ui, t, &theme, accent),
                                        agent::Block::Code { lang, code } => {
                                            egui::Frame::new().fill(mix_dark(&theme)).stroke(egui::Stroke::new(1.0, c(theme.selection))).corner_radius(6).inner_margin(8.0).show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                if !lang.is_empty() {
                                                    ui.label(RichText::new(lang).small().weak());
                                                }
                                                ui.add(egui::Label::new(RichText::new(code).monospace()).selectable(true));
                                                if !streaming || bi + 1 < blocks.len() {
                                                    ui.horizontal(|ui| {
                                                        if ui.small_button("Insert").on_hover_text("Type it at the prompt without pressing Enter").clicked() {
                                                            to_term.push((code.clone(), false));
                                                        }
                                                        if ui.small_button("Run").on_hover_text("Type it and press Enter in the active terminal").clicked() {
                                                            to_term.push((code.clone(), true));
                                                        }
                                                        if ui.small_button("Copy").clicked() {
                                                            ui.ctx().copy_text(code.clone());
                                                        }
                                                    });
                                                }
                                            });
                                        }
                                    }
                                    ui.add_space(4.0);
                                }
                            }
                            ui.add_space(6.0);
                        }
                        if self.agent.running.is_some() && self.agent.msgs.last().map(|m| m.user).unwrap_or(true) {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new("thinking…").weak());
                            });
                        }
                    });
            });
        if let Some(p) = switch_to {
            if p != self.agent.provider {
                // A run from the old provider must not leak into the new one: stop it, and bump
                // the turn so any events still in flight (its session id, late text) are dropped.
                if let Some(r) = self.agent.running.take() {
                    r.stop();
                }
                self.agent.turn += 1;
                self.agent.msgs.clear();
                self.agent.provider = p;
                self.agent.session = None;
                self.agent.detect_started = false;
                self.agent.installed = None;
            }
        }
        if recheck {
            self.agent.detect_started = false;
        }
        if stop {
            if let Some(r) = &self.agent.running {
                r.stop();
            }
        }
        if new_chat {
            if let Some(r) = self.agent.running.take() {
                r.stop();
            }
            self.agent.turn += 1;
            self.agent.msgs.clear();
            self.agent.session = None;
        }
        for (code, run) in to_term {
            self.agent_to_terminal(&code, run);
        }
        if let Some((t, attach_screen)) = send {
            self.agent_send(t, attach_screen);
        }
        if close {
            self.show_agent = false;
        }
    }
}

/// Remove un-modified Enter key presses from this frame's events and report whether there
/// was one. Shift/Ctrl/Alt+Enter are left in place for the focused text box.
pub(super) fn take_plain_enter(events: &mut Vec<egui::Event>) -> bool {
    let mut hit = false;
    events.retain(|e| match e {
        egui::Event::Key {
            key: egui::Key::Enter,
            pressed: true,
            modifiers,
            ..
        } if !modifiers.shift && !modifiers.ctrl && !modifiers.alt && !modifiers.command => {
            hit = true;
            false
        }
        _ => true,
    });
    hit
}

pub(super) fn mix_dark(t: &Theme) -> egui::Color32 {
    let b = c(t.bg);
    let k = if t.dark { 0.0 } else { 255.0 };
    let m = |x: u8| (x as f32 + (k - x as f32) * 0.3) as u8;
    egui::Color32::from_rgb(m(b.r()), m(b.g()), m(b.b()))
}

/// Small markdown renderer for assistant prose: headings, bullets, `code` and **bold**.
pub(super) fn render_markdown(ui: &mut egui::Ui, text: &str, theme: &Theme, accent: egui::Color32) {
    for line in text.lines() {
        let t = line.trim_end();
        if t.trim().is_empty() {
            ui.add_space(4.0);
            continue;
        }
        let (body, size, indent) = if let Some(h) = t
            .strip_prefix("### ")
            .or_else(|| t.strip_prefix("## "))
            .or_else(|| t.strip_prefix("# "))
        {
            (h.to_string(), 15.0, false)
        } else if let Some(b) = t
            .trim_start()
            .strip_prefix("- ")
            .or_else(|| t.trim_start().strip_prefix("* "))
        {
            (format!("•  {b}"), 13.5, true)
        } else {
            (t.to_string(), 13.5, false)
        };
        let heading = t.starts_with('#');
        let mut job = egui::text::LayoutJob::default();
        job.wrap.max_width = ui.available_width() - if indent { 12.0 } else { 0.0 };
        let base = if heading { accent } else { c(theme.fg) };
        let mut code = false;
        let mut bold = false;
        let mut buf = String::new();
        let flush = |job: &mut egui::text::LayoutJob, buf: &mut String, code: bool, bold: bool| {
            if buf.is_empty() {
                return;
            }
            let fmt = egui::TextFormat {
                font_id: if code {
                    egui::FontId::monospace(size - 1.0)
                } else {
                    egui::FontId::proportional(size)
                },
                color: if code {
                    accent
                } else if bold {
                    c(theme.fg)
                } else {
                    base
                },
                background: if code {
                    c(theme.selection).gamma_multiply(0.5)
                } else {
                    egui::Color32::TRANSPARENT
                },
                underline: egui::Stroke::NONE,
                ..Default::default()
            };
            job.append(buf, 0.0, fmt);
            buf.clear();
        };
        let chars: Vec<char> = body.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '`' {
                flush(&mut job, &mut buf, code, bold);
                code = !code;
                i += 1;
            } else if !code && chars[i] == '*' && chars.get(i + 1) == Some(&'*') {
                flush(&mut job, &mut buf, code, bold);
                bold = !bold;
                i += 2;
            } else {
                buf.push(chars[i]);
                i += 1;
            }
        }
        flush(&mut job, &mut buf, code, bold);
        ui.horizontal_wrapped(|ui| {
            if indent {
                ui.add_space(12.0);
            }
            ui.add(egui::Label::new(job).selectable(true));
        });
    }
}
