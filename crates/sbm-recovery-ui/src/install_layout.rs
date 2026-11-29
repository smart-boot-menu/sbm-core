use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use crate::fb::{Color, FontFace, Framebuffer, TextEngine};
use crate::{ACCENT, AMBER, BG_CARD, BORDER, TEXT_DIM, TEXT_MAIN, TEXT_MUTED};

const HEADER: i32 = 42;
const ROW: i32 = 34;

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

struct Segment {
    label: String,
    format: String,
    sectors: u64,
    color: Color,
}

impl Segment {
    fn free(sectors: u64) -> Self {
        Self {
            label: "Unallocated".into(),
            format: String::new(),
            sectors,
            color: BORDER,
        }
    }
}

pub struct InstallLayout {
    current: Vec<Segment>,
    proposed: Vec<Segment>,
    sectors: u64,
    sector_size: u64,
}

impl InstallLayout {
    pub fn from_report(report: &Value) -> Option<Self> {
        let disk = DiskLayout::deserialize(report.get("disk_layout")?).ok()?;
        let created = Vec::<Partition>::deserialize(report.get("created")?).ok()?;
        let esp = report["esp"]["number"].as_u64()?;
        let sector_size = report["storage"]["target_disk"]["logical_sector_size"].as_u64()?;
        let start = disk.first_usable_lba;
        let end = disk.last_usable_lba.checked_add(1)?;
        let sectors = end.checked_sub(start)?;
        if sectors == 0 || sector_size == 0 {
            return None;
        }

        let segments = |after| {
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
                let (name, color) = match (new, u64::from(p.number) == esp, p.name.as_str()) {
                    (true, true, _) => ("New · SBM EFI", ACCENT),
                    (true, _, "root-x86-64") => ("New · Recovery Linux", ACCENT),
                    (true, _, "root-x86-64-verity") => ("New · Integrity hashes", ACCENT),
                    (true, _, name) => (name, ACCENT),
                    (false, true, _) if after => ("EFI · Reused for SBM", AMBER),
                    (false, true, _) => ("EFI system partition", TEXT_DIM),
                    (false, false, "") => ("Partition", TEXT_DIM),
                    (false, false, name) => (name, TEXT_DIM),
                };
                segments.push(Segment {
                    label: format!("#{}  {name}", p.number),
                    format: format_label(disk.formats.get(&p.number).map_or("", String::as_str))
                        .to_owned(),
                    sectors: p.last_lba - p.first_lba + 1,
                    color,
                });
                next = p.last_lba + 1;
            }
            if next < end {
                segments.push(Segment::free(end - next));
            }
            Some(segments)
        };

        Some(Self {
            current: segments(false)?,
            proposed: segments(true)?,
            sectors,
            sector_size,
        })
    }

    fn pages(&self, height: i32) -> (usize, usize) {
        let rows = self.current.len().max(self.proposed.len());
        let per_page = ((height - HEADER) / ROW).max(1) as usize;
        (per_page, rows.div_ceil(per_page))
    }

    pub fn render(
        &self,
        fb: &mut Framebuffer,
        te: &mut TextEngine,
        (x, y, width, height): (i32, i32, i32, i32),
        page: usize,
    ) -> (usize, usize) {
        let (per_page, pages) = self.pages(height);
        let page = page.min(pages - 1);
        let width = (width - 16) / 2;
        let columns = [
            (x, "Current layout", &self.current),
            (x + width + 16, "After install", &self.proposed),
        ];
        for (x, title, segments) in columns {
            fb.draw_text(te, FontFace::SemiBold, 16, x, y, width, title, TEXT_MAIN);
            self.draw_track(fb, (x, y + 23, width), segments);
            for (row, segment) in segments
                .iter()
                .skip(page * per_page)
                .take(per_page)
                .enumerate()
            {
                let y = y + HEADER + row as i32 * ROW;
                fb.fill_rounded_rect(x, y, width, ROW - 4, 5, BG_CARD);
                fb.fill_rect(x + 7, y + 7, 4, 16, segment.color);
                let size = size_label(segment.sectors.saturating_mul(self.sector_size));
                let compact = width < 350 && !segment.format.is_empty();
                let detail = if compact || segment.format.is_empty() {
                    size
                } else {
                    format!("{} · {size}", segment.format)
                };
                let detail_w = te.measure_width(FontFace::Mono, 13, &detail);
                let right = x + width - detail_w - 8;
                fb.draw_text(
                    te,
                    FontFace::Mono,
                    13,
                    right,
                    y + 6,
                    detail_w + 1,
                    &detail,
                    TEXT_MUTED,
                );
                fb.draw_text(
                    te,
                    FontFace::SemiBold,
                    14,
                    x + 17,
                    y + if compact { 2 } else { 5 },
                    (right - x - 24).max(1),
                    &segment.label,
                    TEXT_MAIN,
                );
                if compact {
                    fb.draw_text(
                        te,
                        FontFace::Regular,
                        11,
                        x + 17,
                        y + 16,
                        width - 24,
                        &segment.format,
                        TEXT_MUTED,
                    );
                }
            }
        }
        (page, pages)
    }

    fn draw_track(
        &self,
        fb: &mut Framebuffer,
        (x, y, width): (i32, i32, i32),
        segments: &[Segment],
    ) {
        let minimum = (width / segments.len() as i32).min(6);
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
            fb.fill_rect(x + left, y, right - left - 1, 12, segment.color);
            left = right;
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

fn size_label(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;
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
                    {"number": 5, "first_lba": 2048, "last_lba": 1_640_447, "name": "EFI"},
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
                "Unallocated",
                "#5  EFI system partition",
                "#6  Linux",
                "Unallocated"
            ]
        );
        assert_eq!(
            labels(&layout.proposed),
            [
                "Unallocated",
                "#5  EFI · Reused for SBM",
                "#6  Linux",
                "#1  New · Recovery Linux",
                "#2  New · Integrity hashes",
                "Unallocated",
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
        assert_eq!(layout.pages(HEADER + ROW * 6), (6, 1));
        assert_eq!(layout.pages(HEADER + ROW * 2), (2, 3));
        assert_eq!(layout.current[1].format, "FAT");
        assert_eq!(layout.proposed[1].format, "FAT");
        assert_eq!(layout.current[2].format, "ext4");
        assert_eq!(layout.proposed[3].format, "SquashFS");
        assert_eq!(layout.proposed[4].format, "dm-verity");

        // The two tiny new partitions must each be painted even on a short track.
        let mut fb = Framebuffer::open_or_headless();
        fb.clear(crate::BG_CANVAS);
        layout.draw_track(&mut fb, (0, 0, 200), &layout.proposed);
        let accent = [ACCENT.r, ACCENT.g, ACCENT.b, 255];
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
