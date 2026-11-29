//! Black/white recovery palette, with an opt-in color tint.
//!
//! Status colors (ok, warning, danger) stay in every mode. Surfaces, text,
//! borders, and the accent are neutral unless tint is on.

use std::cell::Cell;
use std::fs::File;
use std::io::Read;

use sbm_protocol::AppearanceConfig;
use sbm_types::SCHEMA_VERSION_V1;

use crate::fb::Color;

#[derive(Clone, Copy)]
struct Palette {
    bg_canvas: Color,
    bg_panel: Color,
    bg_card: Color,
    bg_card_hover: Color,
    border: Color,
    accent: Color,
    accent_hover: Color,
    accent_bg: Color,
    accent_wash: Color,
    green: Color,
    green_bg: Color,
    amber: Color,
    amber_bg: Color,
    amber_bg_hover: Color,
    red: Color,
    red_bg: Color,
    red_bg_hover: Color,
    text_main: Color,
    text_muted: Color,
    text_dim: Color,
    scrim: Color,
}

const APPEARANCE_PATH: &str = "/run/sbm/appearance.json";
const MAX_APPEARANCE_BYTES: u64 = 4096;

thread_local! {
    static DARK: Cell<bool> = const { Cell::new(true) };
    static TINTED: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn apply(dark: bool, tinted: bool) {
    DARK.with(|cell| cell.set(dark));
    TINTED.with(|cell| cell.set(tinted));
}

pub(crate) fn is_dark() -> bool {
    DARK.with(|cell| cell.get())
}

pub(crate) fn is_tinted() -> bool {
    TINTED.with(|cell| cell.get())
}

pub(crate) fn load() -> AppearanceConfig {
    let read = || {
        let mut bytes = Vec::new();
        File::open(APPEARANCE_PATH)
            .ok()?
            .take(MAX_APPEARANCE_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX_APPEARANCE_BYTES {
            return None;
        }
        let config: AppearanceConfig = serde_json::from_slice(&bytes).ok()?;
        (config.schema_version == SCHEMA_VERSION_V1).then_some(config)
    };
    read().unwrap_or_default()
}

fn current() -> Palette {
    match (is_dark(), is_tinted()) {
        (true, false) => Palette {
            bg_canvas: Color::rgb(0, 0, 0),
            bg_panel: Color::rgb(17, 17, 17),
            bg_card: Color::rgb(22, 22, 22),
            bg_card_hover: Color::rgb(34, 34, 34),
            border: Color::rgb(58, 58, 58),
            accent: Color::rgb(255, 255, 255),
            accent_hover: Color::rgb(229, 229, 229),
            accent_bg: Color::rgb(38, 38, 38),
            accent_wash: Color::rgb(38, 38, 38),
            green: Color::rgb(61, 220, 151),
            green_bg: Color::rgb(16, 40, 30),
            amber: Color::rgb(230, 180, 80),
            amber_bg: Color::rgb(48, 36, 16),
            amber_bg_hover: Color::rgb(68, 50, 22),
            red: Color::rgb(255, 93, 93),
            red_bg: Color::rgb(65, 22, 28),
            red_bg_hover: Color::rgb(96, 30, 38),
            text_main: Color::rgb(255, 255, 255),
            text_muted: Color::rgb(163, 163, 163),
            text_dim: Color::rgb(115, 115, 115),
            scrim: Color::rgba(0, 0, 0, 180),
        },
        (false, false) => Palette {
            bg_canvas: Color::rgb(255, 255, 255),
            bg_panel: Color::rgb(247, 247, 247),
            bg_card: Color::rgb(255, 255, 255),
            bg_card_hover: Color::rgb(238, 238, 238),
            border: Color::rgb(212, 212, 212),
            accent: Color::rgb(0, 0, 0),
            accent_hover: Color::rgb(34, 34, 34),
            accent_bg: Color::rgb(232, 232, 232),
            accent_wash: Color::rgb(232, 232, 232),
            green: Color::rgb(13, 122, 79),
            green_bg: Color::rgb(220, 242, 230),
            amber: Color::rgb(154, 103, 0),
            amber_bg: Color::rgb(255, 244, 220),
            amber_bg_hover: Color::rgb(255, 232, 190),
            red: Color::rgb(197, 34, 31),
            red_bg: Color::rgb(254, 226, 226),
            red_bg_hover: Color::rgb(252, 200, 200),
            text_main: Color::rgb(0, 0, 0),
            text_muted: Color::rgb(92, 92, 92),
            text_dim: Color::rgb(115, 115, 115),
            scrim: Color::rgba(0, 0, 0, 140),
        },
        (true, true) => Palette {
            bg_canvas: Color::rgb(11, 15, 23),
            bg_panel: Color::rgb(18, 25, 38),
            bg_card: Color::rgb(24, 33, 50),
            bg_card_hover: Color::rgb(33, 46, 68),
            border: Color::rgb(46, 62, 88),
            accent: Color::rgb(56, 189, 248),
            accent_hover: Color::rgb(125, 211, 252),
            accent_bg: Color::rgb(18, 56, 82),
            accent_wash: Color::rgb(20, 44, 64),
            green: Color::rgb(34, 197, 94),
            green_bg: Color::rgb(16, 48, 30),
            amber: Color::rgb(245, 158, 11),
            amber_bg: Color::rgb(52, 38, 16),
            amber_bg_hover: Color::rgb(68, 50, 22),
            red: Color::rgb(239, 68, 68),
            red_bg: Color::rgb(65, 22, 28),
            red_bg_hover: Color::rgb(96, 30, 38),
            text_main: Color::rgb(241, 245, 249),
            text_muted: Color::rgb(148, 163, 184),
            text_dim: Color::rgb(100, 116, 139),
            scrim: Color::rgba(5, 8, 14, 185),
        },
        (false, true) => Palette {
            bg_canvas: Color::rgb(243, 245, 248),
            bg_panel: Color::rgb(255, 255, 255),
            bg_card: Color::rgb(255, 255, 255),
            bg_card_hover: Color::rgb(232, 238, 245),
            border: Color::rgb(208, 216, 226),
            accent: Color::rgb(3, 105, 161),
            accent_hover: Color::rgb(7, 89, 133),
            accent_bg: Color::rgb(224, 242, 254),
            accent_wash: Color::rgb(224, 242, 254),
            green: Color::rgb(13, 122, 79),
            green_bg: Color::rgb(220, 242, 230),
            amber: Color::rgb(154, 103, 0),
            amber_bg: Color::rgb(255, 244, 220),
            amber_bg_hover: Color::rgb(255, 232, 190),
            red: Color::rgb(197, 34, 31),
            red_bg: Color::rgb(254, 226, 226),
            red_bg_hover: Color::rgb(252, 200, 200),
            text_main: Color::rgb(26, 29, 33),
            text_muted: Color::rgb(82, 94, 105),
            text_dim: Color::rgb(100, 116, 139),
            scrim: Color::rgba(15, 23, 42, 150),
        },
    }
}

pub(crate) fn bg_canvas() -> Color {
    current().bg_canvas
}
pub(crate) fn bg_panel() -> Color {
    current().bg_panel
}
pub(crate) fn bg_card() -> Color {
    current().bg_card
}
pub(crate) fn bg_card_hover() -> Color {
    current().bg_card_hover
}
pub(crate) fn border() -> Color {
    current().border
}
pub(crate) fn accent() -> Color {
    current().accent
}
pub(crate) fn accent_hover() -> Color {
    current().accent_hover
}
pub(crate) fn accent_bg() -> Color {
    current().accent_bg
}
pub(crate) fn accent_wash() -> Color {
    current().accent_wash
}
pub(crate) fn green() -> Color {
    current().green
}
pub(crate) fn green_bg() -> Color {
    current().green_bg
}
pub(crate) fn amber() -> Color {
    current().amber
}
pub(crate) fn amber_bg() -> Color {
    current().amber_bg
}
pub(crate) fn amber_bg_hover() -> Color {
    current().amber_bg_hover
}
pub(crate) fn red() -> Color {
    current().red
}
pub(crate) fn red_bg() -> Color {
    current().red_bg
}
pub(crate) fn red_bg_hover() -> Color {
    current().red_bg_hover
}
pub(crate) fn text_main() -> Color {
    current().text_main
}
pub(crate) fn text_muted() -> Color {
    current().text_muted
}
pub(crate) fn text_dim() -> Color {
    current().text_dim
}
pub(crate) fn scrim() -> Color {
    current().scrim
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_black_and_white_and_tint_is_separate() {
        apply(true, false);
        assert_eq!(bg_canvas(), Color::rgb(0, 0, 0));
        assert_eq!(accent(), Color::rgb(255, 255, 255));
        assert_ne!(green(), text_main());
        apply(false, false);
        assert_eq!(bg_canvas(), Color::rgb(255, 255, 255));
        assert_eq!(text_main(), Color::rgb(0, 0, 0));
        apply(true, true);
        assert_ne!(bg_canvas(), Color::rgb(0, 0, 0));
        assert_ne!(accent(), Color::rgb(255, 255, 255));
        apply(true, false);
    }
}
