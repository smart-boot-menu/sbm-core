//! Controls shared by the screens of the immediate-mode recovery UI.

use crate::fb::{Color, FontFace, Framebuffer, TextEngine};
use crate::{
    Action, HitRect, accent, accent_bg, accent_hover, bg_canvas, bg_card, bg_card_hover, border,
    red, red_bg, red_bg_hover, text_dim, text_main, text_muted,
};

pub(crate) type Rect = (i32, i32, i32, i32);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    Normal,
    /// The one action a screen exists for.
    Primary,
    Danger,
}

/// Drawing context for one frame: the target, fonts, clickable areas and pointer.
pub(crate) struct Ui<'a> {
    pub fb: &'a mut Framebuffer,
    pub te: &'a mut TextEngine,
    pub hits: &'a mut Vec<HitRect>,
    pub cursor: (i32, i32),
}

impl Ui<'_> {
    pub fn hovered(&self, (x, y, w, h): Rect) -> bool {
        let (cx, cy) = self.cursor;
        cx >= x && cx < x + w && cy >= y && cy < y + h
    }

    fn hit(&mut self, (x, y, w, h): Rect, action: Action) {
        self.hits.push(HitRect { x, y, w, h, action });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn text(
        &mut self,
        face: FontFace,
        size: u16,
        x: i32,
        y: i32,
        max_w: i32,
        text: &str,
        color: Color,
    ) {
        self.fb
            .draw_text(self.te, face, size, x, y, max_w.max(1), text, color);
    }

    pub fn width(&mut self, face: FontFace, size: u16, text: &str) -> i32 {
        self.te.measure_width(face, size, text)
    }

    /// Draw `text` right-aligned so that it ends at `right`; returns its left edge.
    pub fn text_right(
        &mut self,
        face: FontFace,
        size: u16,
        right: i32,
        y: i32,
        text: &str,
        color: Color,
    ) -> i32 {
        let w = self.width(face, size, text);
        self.text(face, size, right - w, y, w + 1, text, color);
        right - w
    }

    /// Word-wrap `text` into at most `max_lines` lines and return the height used.
    #[allow(clippy::too_many_arguments)]
    pub fn paragraph(
        &mut self,
        face: FontFace,
        size: u16,
        (x, y, w): (i32, i32, i32),
        line_h: i32,
        max_lines: usize,
        text: &str,
        color: Color,
    ) -> i32 {
        let lines = wrap(self.te, face, size, text, w, max_lines);
        for (index, line) in lines.iter().enumerate() {
            self.text(face, size, x, y + index as i32 * line_h, w, line, color);
        }
        lines.len() as i32 * line_h
    }

    /// Small uppercase heading above a group of controls.
    pub fn section(&mut self, x: i32, y: i32, w: i32, label: &str) {
        self.text(FontFace::SemiBold, 13, x, y, w, label, text_muted());
    }

    /// A push button. `action: None` draws it disabled.
    pub fn button(&mut self, rect: Rect, label: &str, style: Style, action: Option<Action>) {
        let (x, y, w, h) = rect;
        let enabled = action.is_some();
        let hovered = enabled && self.hovered(rect);
        let (fill, border, fg) = match (style, enabled, hovered) {
            (_, false, _) => (bg_card(), border(), text_dim()),
            (Style::Primary, true, false) => (accent(), accent(), bg_canvas()),
            (Style::Primary, true, true) => (accent_hover(), accent(), bg_canvas()),
            (Style::Danger, true, false) => (red_bg(), red(), text_main()),
            (Style::Danger, true, true) => (red_bg_hover(), red(), text_main()),
            (Style::Normal, true, false) => (bg_card(), border(), text_main()),
            (Style::Normal, true, true) => (bg_card_hover(), accent(), text_main()),
        };
        self.fb.fill_rounded_rect(x, y, w, h, 8, fill);
        self.fb.stroke_rounded_rect(x, y, w, h, 8, border);
        let size = if h >= 44 { 17 } else { 16 };
        let tw = self.width(FontFace::SemiBold, size, label);
        let tx = x + ((w - tw) / 2).max(10);
        let ty = y + (h - i32::from(size) - 2) / 2;
        self.text(FontFace::SemiBold, size, tx, ty, w - 16, label, fg);
        if let Some(action) = action {
            self.hit(rect, action);
        }
    }

    /// A selectable row with a radio mark, a title and a detail. Rows taller
    /// than 44 px put the detail under the title; shorter rows right-align it.
    pub fn option(
        &mut self,
        rect: Rect,
        selected: bool,
        title: &str,
        detail: &str,
        action: Option<Action>,
    ) {
        let (x, y, w, h) = rect;
        let enabled = action.is_some();
        let hovered = enabled && !selected && self.hovered(rect);
        let fill = match (selected, hovered) {
            (true, _) => accent_bg(),
            (false, true) => bg_card_hover(),
            (false, false) => bg_card(),
        };
        self.fb.fill_rounded_rect(x, y, w, h, 8, fill);
        self.fb.stroke_rounded_rect(
            x,
            y,
            w,
            h,
            8,
            if selected || hovered {
                accent()
            } else {
                border()
            },
        );
        let mark = if selected || enabled {
            text_muted()
        } else {
            text_dim()
        };
        let (rx, ry) = (x + 14, y + h / 2 - 8);
        self.fb
            .fill_rounded_rect(rx, ry, 16, 16, 8, if selected { accent() } else { mark });
        self.fb.fill_rounded_rect(rx + 2, ry + 2, 12, 12, 6, fill);
        if selected {
            self.fb.fill_rounded_rect(rx + 4, ry + 4, 8, 8, 4, accent());
        }
        let title_color = if selected || enabled {
            text_main()
        } else {
            text_dim()
        };
        let left = x + 42;
        if h >= 44 {
            self.text(
                FontFace::SemiBold,
                15,
                left,
                y + h / 2 - 19,
                w - 54,
                title,
                title_color,
            );
            self.text(
                FontFace::Regular,
                13,
                left,
                y + h / 2 + 2,
                w - 54,
                detail,
                text_muted(),
            );
        } else {
            let detail_w = self.width(FontFace::Regular, 13, detail).min(w / 2);
            let detail_x = x + w - 12 - detail_w;
            self.text(
                FontFace::Regular,
                13,
                detail_x,
                y + h / 2 - 8,
                detail_w + 1,
                detail,
                text_muted(),
            );
            self.text(
                FontFace::SemiBold,
                15,
                left,
                y + h / 2 - 10,
                detail_x - left - 10,
                title,
                title_color,
            );
        }
        if let Some(action) = action {
            self.hit(rect, action);
        }
    }

    /// Mutually exclusive choices shown side by side.
    pub fn segmented(&mut self, (x, y, w, h): Rect, items: &[(&str, bool, Option<Action>)]) {
        self.fb.fill_rounded_rect(x, y, w, h, 8, bg_card());
        self.fb.stroke_rounded_rect(x, y, w, h, 8, border());
        let count = items.len().max(1) as i32;
        for (index, (label, selected, action)) in items.iter().enumerate() {
            let left = x + w * index as i32 / count;
            let right = x + w * (index as i32 + 1) / count;
            let rect = (left + 3, y + 3, right - left - 6, h - 6);
            let enabled = action.is_some();
            if *selected {
                self.fb
                    .fill_rounded_rect(rect.0, rect.1, rect.2, rect.3, 6, accent_bg());
                self.fb
                    .stroke_rounded_rect(rect.0, rect.1, rect.2, rect.3, 6, accent());
            } else if enabled && self.hovered(rect) {
                self.fb
                    .fill_rounded_rect(rect.0, rect.1, rect.2, rect.3, 6, bg_card_hover());
            }
            let color = match (selected, enabled) {
                (true, _) => text_main(),
                (false, true) => text_muted(),
                (false, false) => text_dim(),
            };
            let tw = self.width(FontFace::SemiBold, 15, label);
            let tx = rect.0 + ((rect.2 - tw) / 2).max(6);
            self.text(
                FontFace::SemiBold,
                15,
                tx,
                y + h / 2 - 10,
                rect.2 - 12,
                label,
                color,
            );
            if let Some(action) = action {
                self.hit(rect, action.clone());
            }
        }
    }

    /// Eight dots chasing around a circle; `phase` advances one dot per step.
    pub fn spinner(&mut self, cx: i32, cy: i32, radius: i32, phase: usize) {
        const OFFSETS: [(f32, f32); 8] = [
            (0.0, -1.0),
            (0.707, -0.707),
            (1.0, 0.0),
            (0.707, 0.707),
            (0.0, 1.0),
            (-0.707, 0.707),
            (-1.0, 0.0),
            (-0.707, -0.707),
        ];
        let dot = (radius / 3).max(2);
        for (index, (dx, dy)) in OFFSETS.iter().enumerate() {
            let age = (phase + 8 - index) % 8;
            let alpha = 255u8.saturating_sub(age as u8 * 30);
            let x = cx + (dx * radius as f32) as i32 - dot / 2;
            let y = cy + (dy * radius as f32) as i32 - dot / 2;
            self.fb.fill_rounded_rect(
                x,
                y,
                dot,
                dot,
                dot / 2,
                Color::rgba(accent().r, accent().g, accent().b, alpha),
            );
        }
    }

    /// A rounded pill with a coloured dot and a short label; returns its width.
    pub fn badge(&mut self, right: i32, y: i32, label: &str, color: Color) -> i32 {
        let w = self.width(FontFace::SemiBold, 13, label) + 34;
        let x = right - w;
        self.fb.fill_rounded_rect(x, y, w, 26, 13, bg_card());
        self.fb.stroke_rounded_rect(x, y, w, 26, 13, border());
        self.fb.fill_rounded_rect(x + 11, y + 9, 8, 8, 4, color);
        self.text(
            FontFace::SemiBold,
            13,
            x + 25,
            y + 5,
            w - 30,
            label,
            text_main(),
        );
        w
    }
}

/// Split `text` into lines no wider than `max_w`. The last allowed line ends
/// with an ellipsis when the text does not fit.
pub(crate) fn wrap(
    te: &mut TextEngine,
    face: FontFace,
    size: u16,
    text: &str,
    max_w: i32,
    max_lines: usize,
) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let candidate = if current.is_empty() {
            word.to_owned()
        } else {
            format!("{current} {word}")
        };
        if current.is_empty() || te.measure_width(face, size, &candidate) <= max_w {
            current = candidate;
        } else {
            lines.push(std::mem::replace(&mut current, word.to_owned()));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.len() > max_lines.max(1) {
        lines.truncate(max_lines.max(1));
        if let Some(last) = lines.last_mut() {
            while !last.is_empty() && te.measure_width(face, size, &format!("{last}…")) > max_w {
                last.pop();
            }
            last.push('…');
        }
    }
    lines
}

/// The pre-existing free-function button used by the older screens.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_button(
    fb: &mut Framebuffer,
    te: &mut TextEngine,
    hits: &mut Vec<HitRect>,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    label: &str,
    bg: Color,
    border: Color,
    fg: Color,
    cx: i32,
    cy: i32,
    action: Action,
) {
    let hovered = cx >= x && cx < x + w && cy >= y && cy < y + h;
    let fill = if hovered { bg_card_hover() } else { bg };
    fb.fill_rounded_rect(x, y, w, h, 8, fill);
    fb.stroke_rounded_rect(x, y, w, h, 8, if hovered { accent() } else { border });
    let tw = te.measure_width(FontFace::SemiBold, 16, label);
    let tx = x + ((w - tw) / 2).max(10);
    let ty = y + (h - 18) / 2;
    fb.draw_text(te, FontFace::SemiBold, 16, tx, ty, w - 16, label, fg);
    hits.push(HitRect { x, y, w, h, action });
}
