//! Design system: colour tokens derived from the terminal theme, spacing, and the handful of
//! shared components every screen is built from. Screens should not invent their own colours.

use crate::theme::{c, Theme};
use egui::{Color32, CornerRadius, FontId, Margin, RichText, Stroke};

pub const RADIUS: u8 = 8;
pub const GAP: f32 = 8.0;
pub const PAGE_PAD: i8 = 24;
pub const SIDEBAR_W: f32 = 216.0;

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

/// Semantic colours. Everything is derived from the terminal theme + the user's accent, so the
/// whole app follows the chosen theme.
#[derive(Clone, Copy)]
pub struct Palette {
    /// App background (content area).
    pub bg: Color32,
    /// Sidebar / chrome: one step away from `bg`.
    pub chrome: Color32,
    /// Cards and inputs.
    pub surface: Color32,
    /// Hovered card / row.
    pub raised: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub accent: Color32,
    /// Text on top of `accent`.
    pub on_accent: Color32,
    pub accent_soft: Color32,
    pub success: Color32,
    pub warn: Color32,
    pub danger: Color32,
}

pub fn palette(t: &Theme, accent: u32) -> Palette {
    let bg = c(t.bg);
    let fg = c(t.fg);
    let accent = c(accent);
    let deeper = if t.dark {
        Color32::BLACK
    } else {
        mix(bg, Color32::BLACK, 0.5)
    };
    let lum = |c: Color32| 0.299 * c.r() as f32 + 0.587 * c.g() as f32 + 0.114 * c.b() as f32;
    Palette {
        bg,
        chrome: mix(bg, deeper, if t.dark { 0.28 } else { 0.06 }),
        surface: mix(bg, fg, 0.055),
        raised: mix(bg, fg, 0.10),
        border: mix(bg, fg, 0.13),
        text: fg,
        muted: mix(bg, fg, 0.62),
        faint: mix(bg, fg, 0.40),
        accent,
        on_accent: if lum(accent) > 150.0 {
            Color32::from_rgb(16, 18, 24)
        } else {
            Color32::WHITE
        },
        accent_soft: mix(bg, accent, 0.22),
        success: c(t.ansi[2]),
        warn: c(t.ansi[3]),
        danger: c(t.ansi[1]),
    }
}

/// Apply the design system to egui: typography, spacing, widget shapes and colours.
pub fn apply(ctx: &egui::Context, t: &Theme, accent: u32, scale: f32) {
    let p = palette(t, accent);
    let mut v = if t.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = p.bg;
    v.window_fill = mix(p.bg, p.text, 0.035);
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(10);
    v.extreme_bg_color = mix(p.bg, Color32::BLACK, if t.dark { 0.30 } else { 0.03 });
    v.faint_bg_color = p.surface;
    v.override_text_color = Some(p.text);
    v.selection.bg_fill = p.accent_soft;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.hyperlink_color = p.accent;
    v.popup_shadow = egui::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(90),
    };
    v.window_shadow = egui::Shadow {
        offset: [0, 10],
        blur: 28,
        spread: 0,
        color: Color32::from_black_alpha(110),
    };
    let r = CornerRadius::same(RADIUS);
    let w = &mut v.widgets;
    w.noninteractive.corner_radius = r;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.inactive.corner_radius = r;
    w.inactive.weak_bg_fill = p.surface;
    // rails of sliders and the boxes of checkboxes: must stand out from cards
    w.inactive.bg_fill = mix(p.bg, p.text, 0.20);
    w.inactive.bg_stroke = Stroke::new(1.0, p.border);
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.hovered.corner_radius = r;
    w.hovered.weak_bg_fill = p.raised;
    w.hovered.bg_fill = mix(p.bg, p.text, 0.28);
    w.hovered.bg_stroke = Stroke::new(1.0, mix(p.border, p.text, 0.25));
    w.hovered.fg_stroke = Stroke::new(1.0, p.text);
    w.hovered.expansion = 0.0;
    w.active.corner_radius = r;
    w.active.weak_bg_fill = p.accent_soft;
    w.active.bg_fill = p.accent_soft;
    w.active.bg_stroke = Stroke::new(1.0, p.accent);
    w.active.expansion = 0.0;
    w.open.corner_radius = r;
    w.open.weak_bg_fill = p.raised;
    w.open.bg_stroke = Stroke::new(1.0, p.accent);
    ctx.set_visuals(v);
    ctx.global_style_mut(|s| {
        use egui::TextStyle::*;
        s.text_styles.insert(Heading, FontId::proportional(22.0));
        s.text_styles.insert(Body, FontId::proportional(14.0));
        s.text_styles.insert(Button, FontId::proportional(13.5));
        s.text_styles.insert(Small, FontId::proportional(11.5));
        s.text_styles.insert(Monospace, FontId::monospace(13.0));
        s.spacing.item_spacing = egui::vec2(GAP, GAP);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        s.spacing.menu_margin = Margin::same(8);
        s.spacing.window_margin = Margin::same(16);
        s.spacing.indent = 16.0;
        s.spacing.scroll.bar_width = 8.0;
        s.spacing.scroll.floating = true;
        s.spacing.icon_width = 16.0;
        s.spacing.combo_width = 140.0;
        s.spacing.text_edit_width = 260.0;
    });
    ctx.set_zoom_factor(scale.clamp(0.7, 2.0));
}

/// Filled accent button: the one main action of a screen.
pub fn primary(p: &Palette, text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_owned()).color(p.on_accent).strong())
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(RADIUS))
}

/// Card container.
pub fn card(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
}

/// Page title block: big title, muted subtitle, optional right-aligned actions.
pub fn page_header(
    ui: &mut egui::Ui,
    p: &Palette,
    title: &str,
    subtitle: &str,
    actions: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).size(24.0).strong());
            if !subtitle.is_empty() {
                ui.label(RichText::new(subtitle).color(p.muted));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), actions);
    });
    ui.add_space(14.0);
}

/// Small uppercase label above a group of things.
pub fn section(ui: &mut egui::Ui, p: &Palette, text: &str) {
    ui.add_space(6.0);
    ui.label(
        RichText::new(text.to_uppercase())
            .size(11.0)
            .strong()
            .color(p.faint)
            .extra_letter_spacing(0.8),
    );
    ui.add_space(2.0);
}

/// Rounded tag.
pub fn chip(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(11.0), fg);
    let (rect, _) =
        ui.allocate_exact_size(galley.size() + egui::vec2(12.0, 6.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 20.0, bg);
    ui.painter()
        .galley(rect.min + egui::vec2(6.0, 3.0), galley, fg);
}

/// Coloured dot (status).
pub fn dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

/// Round avatar with an initial.
pub fn avatar(ui: &mut egui::Ui, label: &str, size: f32) {
    const P: [u32; 8] = [
        0x4f8cff, 0x5ad19a, 0xf5c26b, 0xb48cff, 0xff6b81, 0x4fd1e0, 0xe08a4f, 0x8bc34a,
    ];
    let h = label
        .bytes()
        .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
    let col = c(P[(h as usize) % P.len()]);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, size * 0.3, col.gamma_multiply(0.22));
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label
            .chars()
            .next()
            .map(|c| c.to_uppercase().to_string())
            .unwrap_or_else(|| "?".into()),
        FontId::proportional(size * 0.46),
        col,
    );
}

/// Sidebar row. Returns (clicked, close_clicked). `trailing` is a count or empty.
#[allow(clippy::too_many_arguments)]
pub fn nav_row(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    trailing: &str,
    selected: bool,
    lead_dot: Option<Color32>,
    closable: bool,
) -> (bool, bool) {
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 32.0), egui::Sense::click());
    let hovered = resp.hovered();
    let bg = if selected {
        p.accent_soft
    } else if hovered {
        p.raised
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter().clone();
    painter.rect_filled(rect, RADIUS as f32, bg);
    if selected {
        let bar = egui::Rect::from_min_size(
            rect.left_top() + egui::vec2(0.0, 8.0),
            egui::vec2(3.0, rect.height() - 16.0),
        );
        painter.rect_filled(bar, 2.0, p.accent);
    }
    let mut x = rect.left() + 12.0;
    if let Some(col) = lead_dot {
        painter.circle_filled(egui::pos2(x + 3.0, rect.center().y), 3.5, col);
        x += 14.0;
    }
    let fg = if selected { p.text } else { p.muted };
    let max_w = rect.right()
        - x
        - if closable || !trailing.is_empty() {
            30.0
        } else {
            8.0
        };
    let galley = painter.layout_no_wrap(label.to_owned(), FontId::proportional(13.5), fg);
    let clip = egui::Rect::from_min_max(
        egui::pos2(x, rect.top()),
        egui::pos2(x + max_w, rect.bottom()),
    );
    painter.with_clip_rect(clip).galley(
        egui::pos2(x, rect.center().y - galley.size().y / 2.0),
        galley,
        fg,
    );
    let mut close = false;
    if closable && (hovered || selected) {
        let cr = egui::Rect::from_center_size(
            egui::pos2(rect.right() - 16.0, rect.center().y),
            egui::vec2(20.0, 20.0),
        );
        let over = ui.rect_contains_pointer(cr);
        if over {
            painter.rect_filled(cr, 5.0, p.border);
        }
        painter.text(
            cr.center(),
            egui::Align2::CENTER_CENTER,
            "×",
            FontId::proportional(15.0),
            if over { p.text } else { p.faint },
        );
        if over && resp.clicked() {
            close = true;
        }
    } else if !trailing.is_empty() {
        painter.text(
            egui::pos2(rect.right() - 12.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            trailing,
            FontId::proportional(11.5),
            p.faint,
        );
    }
    let clicked = resp
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
        && !close;
    (clicked, close)
}

/// Centered empty state.
pub fn empty_state(ui: &mut egui::Ui, p: &Palette, title: &str, body: &str) {
    ui.add_space(48.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).size(18.0).strong());
        ui.add_space(2.0);
        ui.label(RichText::new(body).color(p.muted));
    });
}

/// A password box with a Show / Hide toggle (and optionally Copy), like Termius' eye button.
/// `reveal` is the caller's state, so it resets when the form it belongs to is closed.
pub fn secret_field(
    ui: &mut egui::Ui,
    value: &mut String,
    reveal: &mut bool,
    hint: &str,
    width: f32,
    copy: bool,
) -> egui::Response {
    ui.horizontal(|ui| {
        let r = ui.add(
            egui::TextEdit::singleline(value)
                .password(!*reveal)
                .hint_text(hint.to_owned())
                .desired_width(width),
        );
        if ui
            .button(if *reveal { "Hide" } else { "Show" })
            .on_hover_text("Show or hide what is typed here")
            .clicked()
        {
            *reveal = !*reveal;
        }
        if copy && !value.is_empty() && ui.button("Copy").clicked() {
            ui.ctx().copy_text(value.clone());
        }
        r
    })
    .inner
}

/// [`secret_field`] for one-off boxes: the toggle is remembered by egui under `salt`.
pub fn secret_field_mem(
    ui: &mut egui::Ui,
    value: &mut String,
    salt: &str,
    hint: &str,
    width: f32,
) -> egui::Response {
    let id = egui::Id::unique(("secret_reveal", salt));
    let mut reveal = ui.data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    let r = secret_field(ui, value, &mut reveal, hint, width, false);
    // an emptied box (submitted, cancelled) starts hidden again
    ui.data_mut(|d| d.insert_temp(id, reveal && !value.is_empty()));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_on_accent_stays_readable() {
        let t = crate::theme::find("Tokyo Night");
        assert_eq!(
            palette(&t, 0xffffff).on_accent,
            Color32::from_rgb(16, 18, 24)
        );
        assert_eq!(palette(&t, 0x1133aa).on_accent, Color32::WHITE);
    }

    #[test]
    fn surfaces_step_away_from_background_in_every_theme() {
        for t in crate::theme::themes() {
            let p = palette(&t, 0x7aa2f7);
            assert_ne!(p.surface, p.bg, "{}", t.name);
            assert_ne!(p.raised, p.surface, "{}", t.name);
            assert_ne!(p.muted, p.text, "{}", t.name);
        }
    }
}
