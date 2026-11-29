//! The disk layout before and after a previewed install.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use crate::fb::{Color, FontFace};
use crate::widgets::{Rect, Ui};
use crate::{accent, accent_wash, amber, bg_card, border, text_dim, text_main, text_muted};

const ROW: i32 = 32;
const MIB: u64 = 1 << 20;

#[derive(Deserialize)]
struct DiskLayout {
    first_usable_lba: u64,
    last_usable_lba: u64,
    partitions: Vec<Partition>,
    #[serde(default)]
    formats: BTreeMap<u32, String>,
}

#[derive(Deserialize)]
struct Partition {
    number: u32,
    first_lba: u64,
    last_lba: u64,
    name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Kept,
    New,
    /// An existing EFI partition that receives the SBM files.
    Reused,
    Free,
}

impl Change {
    fn color(self) -> Color {
        match self {
            Self::Kept => text_dim(),
            Self::New => accent(),
            Self::Reused => amber(),
            Self::Free => border(),
        }
    }
}

pub(crate) struct Segment {
    pub label: String,
    pub format: String,
    pub sectors: u64,
    pub change: Change,
}

pub struct InstallLayout {
    current: Vec<Segment>,
    proposed: Vec<Segment>,
    sectors: u64,
    sector_size: u64,
    /// What the plan does, in the user's terms.
    pub summary: Vec<String>,
}

impl InstallLayout {
    pub fn from_report(report: &Value) -> Option<Self> {
        let disk = DiskLayout::deserialize(report.get("disk_layout")?).ok()?;
        let created = Vec::<Partition>::deserialize(report.get("created")?).ok()?;
        let esp = u32::try_from(report["esp"]["number"].as_u64()?).ok()?;
        let sector_size = report["storage"]["target_disk"]["logical_sector_size"].as_u64()?;
        let start = disk.first_usable_lba;
        let end = disk.last_usable_lba.checked_add(1)?;
        let sectors = end.checked_sub(start)?;
        if sectors == 0 || sector_size == 0 {
            return None;
        }

        let name = |p: &Partition, new: bool| -> String {
            let label = match (new, p.number == esp, p.name.trim()) {
                (true, true, _) => "SBM EFI partition",
                (true, _, "root-x86-64") => "Recovery Linux",
                (true, _, "root-x86-64-verity") => "Recovery Linux integrity data",
                (_, true, "") => "EFI system partition",
                (_, _, "") => "Partition",
                (_, _, name) => name,
            };
            format!("#{}  {label}", p.number)
        };
        let segments = |after: bool| {
            let mut parts: Vec<_> = disk.partitions.iter().map(|p| (p, false)).collect();
            if after {
                parts.extend(created.iter().map(|p| (p, true)));
            }
            parts.sort_by_key(|(p, _)| p.first_lba);
            let mut segments = Vec::new();
            let mut next = start;
            for (p, new) in parts {
                if p.first_lba < next || p.last_lba < p.first_lba || p.last_lba >= end {
                    return None;
                }
                if p.first_lba > next {
                    segments.push(Segment::free(p.first_lba - next));
                }
                let change = match (new, after && p.number == esp) {
                    (true, _) => Change::New,
                    (false, true) => Change::Reused,
                    (false, false) => Change::Kept,
                };
                let format = disk.formats.get(&p.number).map_or("", String::as_str);
                segments.push(Segment {
                    label: name(p, new),
                    format: format_label(format).to_owned(),
                    sectors: p.last_lba - p.first_lba + 1,
                    change,
                });
                next = p.last_lba + 1;
            }
            if next < end {
                segments.push(Segment::free(end - next));
            }
            Some(segments)
        };

        let mut summary = Vec::new();
        if let Some(first) = created.iter().min_by_key(|p| p.first_lba) {
            let bytes = created
                .iter()
                .map(|p| (p.last_lba - p.first_lba + 1).saturating_mul(sector_size))
                .sum();
            let place = disk
                .partitions
                .iter()
                .filter(|p| p.last_lba < first.first_lba)
                .max_by_key(|p| p.last_lba)
                .map_or_else(
                    || "at the start of the drive".to_owned(),
                    |p| format!("after {}", name(p, false).replace("  ", " ")),
                );
            let count = match created.len() {
                1 => "1 partition".to_owned(),
                n => format!("{n} partitions"),
            };
            summary.push(format!(
                "Creates {count} ({}) in free space {place}",
                size_label(bytes)
            ));
        }
        summary.push(if created.iter().any(|p| p.number == esp) {
            "Puts the boot menu on the new SBM EFI partition".to_owned()
        } else {
            let reused = disk.partitions.iter().find(|p| p.number == esp)?;
            format!(
                "Adds the boot menu to {} (EFI/sbm)",
                name(reused, false).replace("  ", " ")
            )
        });
        summary.push("Puts Smart Boot Menu first in the UEFI boot order".into());
        summary.push("Does not resize, move or delete any existing partition".into());

        Some(Self {
            current: segments(false)?,
            proposed: segments(true)?,
            sectors,
            sector_size,
            summary,
        })
    }

    /// Rows worth listing: partitions and free space of at least 1 MiB.
    fn rows(&self) -> Vec<&Segment> {
        self.proposed
            .iter()
            .filter(|s| {
                s.change != Change::Free || s.sectors.saturating_mul(self.sector_size) >= MIB
            })
            .collect()
    }

    pub fn pages(&self, list_h: i32) -> (usize, usize) {
        let per_page = (list_h / ROW).max(1) as usize;
        (per_page, self.rows().len().div_ceil(per_page).max(1))
    }

    /// Height of the bars and legend above the list.
    pub const MAP_H: i32 = 84;

    /// Draw both maps, a legend and one page of the after-install list.
    /// Returns the page shown and the page count.
    pub fn render(&self, ui: &mut Ui, (x, y, w, h): Rect, page: usize) -> (usize, usize) {
        let label_w = 52;
        for (row, (title, segments)) in [("Now", &self.current), ("After", &self.proposed)]
            .into_iter()
            .enumerate()
        {
            let ty = y + row as i32 * 26;
            ui.text(FontFace::SemiBold, 13, x, ty, label_w, title, text_muted());
            self.draw_track(ui, (x + label_w, ty + 3, w - label_w), segments);
        }
        let mut lx = x + label_w;
        for (label, change) in [
            ("New", Change::New),
            ("Gets SBM files", Change::Reused),
            ("Unchanged", Change::Kept),
            ("Free space", Change::Free),
        ] {
            if change == Change::Reused && !self.proposed.iter().any(|s| s.change == change) {
                continue;
            }
            ui.fb.fill_rect(lx, y + 60, 10, 10, change.color());
            ui.text(
                FontFace::Regular,
                13,
                lx + 16,
                y + 56,
                140,
                label,
                text_muted(),
            );
            lx += ui.width(FontFace::Regular, 13, label) + 40;
        }

        let list_y = y + Self::MAP_H;
        let (per_page, pages) = self.pages(h - Self::MAP_H);
        let page = page.min(pages - 1);
        for (index, segment) in self
            .rows()
            .into_iter()
            .skip(page * per_page)
            .take(per_page)
            .enumerate()
        {
            let ry = list_y + index as i32 * ROW;
            let fill = if segment.change == Change::New {
                accent_wash()
            } else {
                bg_card()
            };
            ui.fb.fill_rounded_rect(x, ry, w, ROW - 4, 5, fill);
            ui.fb
                .fill_rect(x + 8, ry + 6, 4, ROW - 16, segment.change.color());
            let size = size_label(segment.sectors.saturating_mul(self.sector_size));
            let detail = if segment.format.is_empty() || w < 420 {
                size
            } else {
                format!("{} · {size}", segment.format)
            };
            let mut right = ui.text_right(
                FontFace::Mono,
                13,
                x + w - 10,
                ry + 6,
                &detail,
                text_muted(),
            );
            let tag = match segment.change {
                Change::New => Some(("New", accent())),
                Change::Reused => Some(("+ SBM files", amber())),
                _ => None,
            };
            if let Some((tag, color)) = tag {
                let tw = ui.width(FontFace::SemiBold, 12, tag) + 16;
                right -= tw + 12;
                ui.fb.fill_rounded_rect(
                    right,
                    ry + 4,
                    tw,
                    20,
                    10,
                    Color::rgba(color.r, color.g, color.b, 48),
                );
                ui.text(FontFace::SemiBold, 12, right + 8, ry + 7, tw, tag, color);
            }
            let label = if segment.change == Change::Free {
                "Free space"
            } else {
                &segment.label
            };
            let color = if segment.change == Change::Free {
                text_muted()
            } else {
                text_main()
            };
            ui.text(
                FontFace::SemiBold,
                14,
                x + 22,
                ry + 5,
                right - x - 32,
                label,
                color,
            );
        }
        (page, pages)
    }

    fn draw_track(&self, ui: &mut Ui, (x, y, width): (i32, i32, i32), segments: &[Segment]) {
        let minimum = (width / segments.len().max(1) as i32).min(6);
        if minimum < 2 {
            return;
        }
        let remaining = width - minimum * segments.len() as i32;
        let mut sectors = 0_u64;
        let mut left = 0;
        for (index, segment) in segments.iter().enumerate() {
            sectors += segment.sectors;
            let proportional = u128::from(sectors) * remaining as u128 / u128::from(self.sectors);
            let right = minimum * (index as i32 + 1) + proportional as i32;
            ui.fb
                .fill_rect(x + left, y, right - left - 1, 14, segment.change.color());
            left = right;
        }
    }
}

impl Segment {
    fn free(sectors: u64) -> Self {
        Self {
            label: "Free space".into(),
            format: String::new(),
            sectors,
            change: Change::Free,
        }
    }
}

fn format_label(format: &str) -> &str {
    match format {
        "vfat" => "FAT",
        "fat32" => "FAT32",
        "squashfs" => "SquashFS",
        "erofs" => "EROFS",
        "ntfs" => "NTFS",
        "exfat" => "exFAT",
        "DM_verity_hash" => "dm-verity",
        "" => "Unknown",
        other => other,
    }
}

pub(crate) fn size_label(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    match bytes {
        GIB.. => format!("{:.1} GiB", bytes as f64 / GIB as f64),
        MIB.. => format!("{:.1} MiB", bytes as f64 / MIB as f64),
        1024.. => format!("{:.0} KiB", bytes as f64 / 1024.0),
        _ => format!("{bytes} B"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fb::{Framebuffer, TextEngine};
    use serde_json::json;

    #[test]
    fn comparison_shows_existing_and_small_new_partitions_in_disk_order() {
        let report = json!({
            "storage": {"target_disk": {"logical_sector_size": 512}},
            "esp": {"number": 5},
            "disk_layout": {
                "first_usable_lba": 34,
                "last_usable_lba": 1_953_525_134_u64,
                "formats": {"1": "squashfs", "2": "dm-verity", "5": "vfat", "6": "ext4"},
                "partitions": [
                    {"number": 6, "first_lba": 1_640_448, "last_lba": 1_075_382_271_u64, "name": "Linux"},
                    {"number": 5, "first_lba": 2048, "last_lba": 1_640_447, "name": ""},
                ],
            },
            "created": [
                {"number": 1, "first_lba": 1_075_382_272_u64, "last_lba": 1_075_806_207_u64, "name": "root-x86-64"},
                {"number": 2, "first_lba": 1_075_806_208_u64, "last_lba": 1_075_810_303_u64, "name": "root-x86-64-verity"},
            ],
        });
        let layout = InstallLayout::from_report(&report).expect("valid layout");
        let labels =
            |segments: &[Segment]| segments.iter().map(|s| s.label.clone()).collect::<Vec<_>>();
        assert_eq!(
            labels(&layout.current),
            [
                "Free space",
                "#5  EFI system partition",
                "#6  Linux",
                "Free space"
            ]
        );
        assert_eq!(
            labels(&layout.proposed),
            [
                "Free space",
                "#5  EFI system partition",
                "#6  Linux",
                "#1  Recovery Linux",
                "#2  Recovery Linux integrity data",
                "Free space",
            ]
        );
        let changes = layout.proposed.iter().map(|s| s.change).collect::<Vec<_>>();
        assert_eq!(
            changes,
            [
                Change::Free,
                Change::Reused,
                Change::Kept,
                Change::New,
                Change::New,
                Change::Free
            ]
        );
        assert_eq!(
            layout.proposed[4].sectors * layout.sector_size,
            2 * (1 << 20)
        );
        assert_eq!(
            layout.proposed.iter().map(|s| s.sectors).sum::<u64>(),
            layout.sectors
        );
        // The 1007 KiB alignment gap is drawn on the map but not listed.
        assert_eq!(layout.rows().len(), 5);
        assert_eq!(layout.pages(ROW * 5), (5, 1));
        assert_eq!(layout.pages(ROW * 2), (2, 3));
        assert_eq!(layout.current[1].format, "FAT");
        assert_eq!(layout.proposed[3].format, "SquashFS");
        assert_eq!(layout.proposed[4].format, "dm-verity");
        assert_eq!(
            layout.summary,
            [
                "Creates 2 partitions (209.0 MiB) in free space after #6 Linux",
                "Adds the boot menu to #5 EFI system partition (EFI/sbm)",
                "Puts Smart Boot Menu first in the UEFI boot order",
                "Does not resize, move or delete any existing partition",
            ]
        );

        // The two tiny new partitions must each be painted even on a short track.
        let mut fb = Framebuffer::open_or_headless();
        let mut te = TextEngine::new();
        let mut hits = Vec::new();
        fb.clear(crate::bg_canvas());
        let mut ui = Ui {
            fb: &mut fb,
            te: &mut te,
            hits: &mut hits,
            cursor: (-1, -1),
        };
        layout.draw_track(&mut ui, (0, 0, 200), &layout.proposed);
        let accent = [accent().r, accent().g, accent().b, 255];
        let groups = fb.rgba[..200 * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|pixel| *pixel == accent)
            .fold((false, 0), |(previous, count), current| {
                (current, count + usize::from(current && !previous))
            });
        assert_eq!(groups.1, 2);
    }
}
