//! Direct `/dev/fb0` linear framebuffer renderer + built-in QOI remote screen encoder.
//! Zero Wayland, zero X11, zero Mesa, zero LLVM, zero GTK, zero `unsafe`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use ab_glyph::{Font, FontRef, PxScale, ScaleFont};

const FONT_REGULAR: &[u8] =
    include_bytes!("../../sbm-ui/assets/fonts/AtkinsonHyperlegibleNext-Regular.ttf");
const FONT_SEMIBOLD: &[u8] =
    include_bytes!("../../sbm-ui/assets/fonts/AtkinsonHyperlegibleNext-SemiBold.ttf");
const FONT_MONO: &[u8] =
    include_bytes!("../../sbm-ui/assets/fonts/AtkinsonHyperlegibleMono-Regular.ttf");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FontFace {
    Regular,
    SemiBold,
    Mono,
}

#[derive(Clone)]
struct CachedGlyph {
    width: i32,
    height: i32,
    left: i32,
    top: i32,
    advance: f32,
    alpha: Vec<u8>,
}

pub struct TextEngine {
    regular: FontRef<'static>,
    semibold: FontRef<'static>,
    mono: FontRef<'static>,
    cache: HashMap<(FontFace, u16, char), CachedGlyph>,
}

impl TextEngine {
    pub fn new() -> Self {
        Self {
            regular: FontRef::try_from_slice(FONT_REGULAR).expect("valid regular font"),
            semibold: FontRef::try_from_slice(FONT_SEMIBOLD).expect("valid semibold font"),
            mono: FontRef::try_from_slice(FONT_MONO).expect("valid mono font"),
            cache: HashMap::with_capacity(512),
        }
    }

    fn font(&self, face: FontFace) -> &FontRef<'static> {
        match face {
            FontFace::Regular => &self.regular,
            FontFace::SemiBold => &self.semibold,
            FontFace::Mono => &self.mono,
        }
    }

    fn glyph(&mut self, face: FontFace, size: u16, ch: char) -> CachedGlyph {
        let key = (face, size, ch);
        if let Some(g) = self.cache.get(&key) {
            return g.clone();
        }
        let font = self.font(face);
        let scale = PxScale::from(size as f32);
        let scaled = font.as_scaled(scale);
        let gid = font.glyph_id(ch);
        let advance = scaled.h_advance(gid);
        let positioned = gid.with_scale_and_position(scale, ab_glyph::point(0.0, scaled.ascent()));
        let built = if let Some(outline) = font.outline_glyph(positioned) {
            let bb = outline.px_bounds();
            let w = (bb.width().ceil() as i32).max(0);
            let h = (bb.height().ceil() as i32).max(0);
            let mut alpha = vec![0u8; (w * h) as usize];
            outline.draw(|x, y, c| {
                let idx = (y as i32 * w + x as i32) as usize;
                if let Some(slot) = alpha.get_mut(idx) {
                    *slot = (c.clamp(0.0, 1.0) * 255.0) as u8;
                }
            });
            CachedGlyph {
                width: w,
                height: h,
                left: bb.min.x.floor() as i32,
                top: bb.min.y.floor() as i32,
                advance,
                alpha,
            }
        } else {
            CachedGlyph {
                width: 0,
                height: 0,
                left: 0,
                top: 0,
                advance,
                alpha: Vec::new(),
            }
        };
        if self.cache.len() > 2048 {
            self.cache.clear();
        }
        self.cache.insert(key, built.clone());
        built
    }

    pub fn measure_width(&mut self, face: FontFace, size: u16, text: &str) -> i32 {
        let mut x = 0.0f32;
        for ch in text.chars() {
            x += self.glyph(face, size, ch).advance;
        }
        x.ceil() as i32
    }
}

pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
    stride_bytes: usize,
    bpp: u32,
    fb_file: Option<File>,
    fb_name: Option<String>,
    /// Linear RGBA8888 backbuffer (4 bytes/pixel).
    pub rgba: Vec<u8>,
    /// Converted BGRA/RGB scanline staging buffer for `/dev/fb0` blits.
    device_buf: Vec<u8>,
}

impl Framebuffer {
    pub fn open_or_headless() -> Self {
        if let Some(fb) = Self::try_open_fb0() {
            return fb;
        }
        let width = 1280u32;
        let height = 720u32;
        Self {
            width,
            height,
            stride_bytes: (width * 4) as usize,
            bpp: 32,
            fb_file: None,
            fb_name: None,
            rgba: vec![0u8; (width * height * 4) as usize],
            device_buf: Vec::new(),
        }
    }

    pub fn try_open_fb0() -> Option<Self> {
        let fb_name = Self::current_fb_name()?;
        let vsize = fs::read_to_string("/sys/class/graphics/fb0/virtual_size").ok()?;
        let (ws, hs) = vsize.trim().split_once(',')?;
        let width: u32 = ws.trim().parse().ok()?;
        let height: u32 = hs.trim().parse().ok()?;
        if width < 320 || height < 240 || width > 7680 || height > 4320 {
            return None;
        }
        let bpp: u32 = fs::read_to_string("/sys/class/graphics/fb0/bits_per_pixel")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(32);
        if bpp != 32 && bpp != 24 {
            return None;
        }
        let stride_bytes: usize = fs::read_to_string("/sys/class/graphics/fb0/stride")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or((width * (bpp / 8)) as usize);
        let fb_file = OpenOptions::new().write(true).open("/dev/fb0").ok()?;
        let rgba = vec![0u8; (width as usize) * (height as usize) * 4];
        let device_buf = vec![0u8; stride_bytes * (height as usize)];
        Some(Self {
            width,
            height,
            stride_bytes,
            bpp,
            fb_file: Some(fb_file),
            fb_name: Some(fb_name),
            rgba,
            device_buf,
        })
    }

    pub fn has_hardware_fb(&self) -> bool {
        self.fb_file.is_some()
    }

    pub fn hardware_fb_changed(&self) -> bool {
        Self::current_fb_name().is_some_and(|name| self.fb_name.as_deref() != Some(&name))
    }

    fn current_fb_name() -> Option<String> {
        fs::read_to_string("/sys/class/graphics/fb0/name").ok()
    }

    pub fn release_hardware_fb(&mut self) {
        self.fb_file = None;
    }

    pub fn clear(&mut self, c: Color) {
        for px in self.rgba.as_chunks_mut::<4>().0 {
            px[0] = c.r;
            px[1] = c.g;
            px[2] = c.b;
            px[3] = 255;
        }
    }

    #[inline]
    pub fn blend_px(&mut self, x: i32, y: i32, c: Color) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 || c.a == 0 {
            return;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        if c.a == 255 {
            self.rgba[idx] = c.r;
            self.rgba[idx + 1] = c.g;
            self.rgba[idx + 2] = c.b;
            self.rgba[idx + 3] = 255;
        } else {
            let a = c.a as u32;
            let inv = 255 - a;
            self.rgba[idx] = ((c.r as u32 * a + self.rgba[idx] as u32 * inv) / 255) as u8;
            self.rgba[idx + 1] = ((c.g as u32 * a + self.rgba[idx + 1] as u32 * inv) / 255) as u8;
            self.rgba[idx + 2] = ((c.b as u32 * a + self.rgba[idx + 2] as u32 * inv) / 255) as u8;
            self.rgba[idx + 3] = 255;
        }
    }

    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: Color) {
        let x0 = x.max(0).min(self.width as i32);
        let y0 = y.max(0).min(self.height as i32);
        let x1 = (x + w).max(0).min(self.width as i32);
        let y1 = (y + h).max(0).min(self.height as i32);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for yy in y0..y1 {
            if c.a == 255 {
                let row = ((yy as usize) * (self.width as usize) + (x0 as usize)) * 4;
                let span = (x1 - x0) as usize;
                for px in self.rgba[row..row + span * 4].as_chunks_mut::<4>().0 {
                    px[0] = c.r;
                    px[1] = c.g;
                    px[2] = c.b;
                    px[3] = 255;
                }
            } else {
                for xx in x0..x1 {
                    self.blend_px(xx, yy, c);
                }
            }
        }
    }

    pub fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, radius: i32, c: Color) {
        if w <= 0 || h <= 0 {
            return;
        }
        let r = radius.min(w / 2).min(h / 2).max(0);
        if r == 0 {
            self.fill_rect(x, y, w, h, c);
            return;
        }
        // Fast center rectangle
        self.fill_rect(x, y + r, w, h - 2 * r, c);
        self.fill_rect(x + r, y, w - 2 * r, r, c);
        self.fill_rect(x + r, y + h - r, w - 2 * r, r, c);

        // Antialiased corners
        let rf = r as f32;
        for dy in 0..r {
            for dx in 0..r {
                let fx = rf - (dx as f32 + 0.5);
                let fy = rf - (dy as f32 + 0.5);
                let dist = (fx * fx + fy * fy).sqrt() - rf;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov <= 0.0 {
                    continue;
                }
                let ac = Color::rgba(c.r, c.g, c.b, ((c.a as f32) * cov) as u8);
                self.blend_px(x + dx, y + dy, ac);
                self.blend_px(x + w - 1 - dx, y + dy, ac);
                self.blend_px(x + dx, y + h - 1 - dy, ac);
                self.blend_px(x + w - 1 - dx, y + h - 1 - dy, ac);
            }
        }
    }

    pub fn stroke_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, radius: i32, c: Color) {
        if w <= 2 || h <= 2 {
            return;
        }
        let r = radius.min(w / 2).min(h / 2).max(0);
        self.fill_rect(x + r, y, w - 2 * r, 1, c);
        self.fill_rect(x + r, y + h - 1, w - 2 * r, 1, c);
        self.fill_rect(x, y + r, 1, h - 2 * r, c);
        self.fill_rect(x + w - 1, y + r, 1, h - 2 * r, c);
        if r > 0 {
            let rf = r as f32;
            for dy in 0..r {
                for dx in 0..r {
                    let fx = rf - (dx as f32 + 0.5);
                    let fy = rf - (dy as f32 + 0.5);
                    let d = ((fx * fx + fy * fy).sqrt() - (rf - 0.5)).abs();
                    let cov = (1.0 - d).clamp(0.0, 1.0);
                    if cov <= 0.05 {
                        continue;
                    }
                    let ac = Color::rgba(c.r, c.g, c.b, ((c.a as f32) * cov) as u8);
                    self.blend_px(x + dx, y + dy, ac);
                    self.blend_px(x + w - 1 - dx, y + dy, ac);
                    self.blend_px(x + dx, y + h - 1 - dy, ac);
                    self.blend_px(x + w - 1 - dx, y + h - 1 - dy, ac);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &mut self,
        text_eng: &mut TextEngine,
        face: FontFace,
        size: u16,
        x: i32,
        y: i32,
        max_w: i32,
        text: &str,
        color: Color,
    ) {
        let mut cursor_x = x as f32;
        let limit_x = (x + max_w) as f32;
        for ch in text.chars() {
            let g = text_eng.glyph(face, size, ch);
            if cursor_x + g.advance > limit_x && max_w > 0 {
                break;
            }
            if g.width > 0 && g.height > 0 {
                let gx0 = cursor_x.floor() as i32 + g.left;
                let gy0 = y + g.top;
                for gy in 0..g.height {
                    for gx in 0..g.width {
                        let a = g.alpha[(gy * g.width + gx) as usize];
                        if a > 0 {
                            let eff = ((a as u32 * color.a as u32) / 255) as u8;
                            self.blend_px(
                                gx0 + gx,
                                gy0 + gy,
                                Color::rgba(color.r, color.g, color.b, eff),
                            );
                        }
                    }
                }
            }
            cursor_x += g.advance;
        }
    }

    /// Crisp 16x22 white-outlined arrow cursor.
    pub fn draw_cursor(&mut self, cx: i32, cy: i32) {
        const ROWS: &[&str] = &[
            "#",
            "##",
            "#.#",
            "#..#",
            "#...#",
            "#....#",
            "#.....#",
            "#......#",
            "#.......#",
            "#........#",
            "#.....#####",
            "#..#..#",
            "#.# #..#",
            "##  #..#",
            "#    #..#",
            "     #..#",
            "      ##",
        ];
        for (dy, row) in ROWS.iter().enumerate() {
            for (dx, ch) in row.chars().enumerate() {
                match ch {
                    '#' => self.blend_px(cx + dx as i32, cy + dy as i32, Color::rgb(12, 16, 24)),
                    '.' => self.blend_px(cx + dx as i32, cy + dy as i32, Color::rgb(248, 250, 252)),
                    _ => {}
                }
            }
        }
    }

    /// Flush the backbuffer and report whether it reached a local framebuffer.
    pub fn present(&mut self) -> std::io::Result<bool> {
        let Some(fb) = self.fb_file.as_mut() else {
            return Ok(false);
        };
        let w = self.width as usize;
        let h = self.height as usize;
        if self.bpp == 32 {
            for y in 0..h {
                let src = &self.rgba[y * w * 4..(y + 1) * w * 4];
                let dst =
                    &mut self.device_buf[y * self.stride_bytes..y * self.stride_bytes + w * 4];
                for (s, d) in src
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0)
                {
                    d[0] = s[2]; // B
                    d[1] = s[1]; // G
                    d[2] = s[0]; // R
                    d[3] = 255;
                }
            }
        } else {
            for y in 0..h {
                let src = &self.rgba[y * w * 4..(y + 1) * w * 4];
                let dst =
                    &mut self.device_buf[y * self.stride_bytes..y * self.stride_bytes + w * 3];
                for (s, d) in src
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<3>().0)
                {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                }
            }
        }
        fb.seek(SeekFrom::Start(0))?;
        fb.write_all(&self.device_buf)?;
        Ok(true)
    }

    /// Encode current RGBA frame to compact QOI (~25-60 KiB) and write atomically for `:7483/screen`.
    pub fn write_qoi_snapshot(&self, dest: &Path) {
        let qoi = encode_qoi_rgb(self.width, self.height, &self.rgba);
        let tmp = dest.with_extension("qoi.tmp");
        if fs::write(&tmp, &qoi).is_ok() {
            let _ = fs::rename(&tmp, dest);
        }
    }
}

/// Fast pure-Rust QOI encoder (RGB, channels=3) for zero-bloat browser remote screen streaming.
pub fn encode_qoi_rgb(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((width * height) as usize / 6 + 64);
    out.extend_from_slice(b"qoif");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.push(3); // RGB
    out.push(0); // sRGB

    let mut index = [(0u8, 0u8, 0u8, 0u8); 64];
    let (mut pr, mut pg, mut pb) = (0u8, 0u8, 0u8);
    let mut run = 0u8;
    let total = (width as usize) * (height as usize);

    for (i, px) in rgba.as_chunks::<4>().0.iter().enumerate() {
        let (r, g, b) = (px[0], px[1], px[2]);
        if r == pr && g == pg && b == pb {
            run += 1;
            if run == 62 || i + 1 == total {
                out.push(0xc0 | (run - 1));
                run = 0;
            }
            continue;
        }
        if run > 0 {
            out.push(0xc0 | (run - 1));
            run = 0;
        }
        let idx = ((r as usize) * 3 + (g as usize) * 5 + (b as usize) * 7 + 255 * 11) & 63;
        if index[idx] == (r, g, b, 255) {
            out.push(idx as u8);
        } else {
            index[idx] = (r, g, b, 255);
            let vr = r.wrapping_sub(pr) as i8;
            let vg = g.wrapping_sub(pg) as i8;
            let vb = b.wrapping_sub(pb) as i8;
            let vgr = vr.wrapping_sub(vg);
            let vgb = vb.wrapping_sub(vg);
            if (-2..=1).contains(&vr) && (-2..=1).contains(&vg) && (-2..=1).contains(&vb) {
                out.push(
                    0x40 | (((vr + 2) as u8) << 4) | (((vg + 2) as u8) << 2) | ((vb + 2) as u8),
                );
            } else if (-32..=31).contains(&vg) && (-8..=7).contains(&vgr) && (-8..=7).contains(&vgb)
            {
                out.push(0x80 | ((vg + 32) as u8));
                out.push((((vgr + 8) as u8) << 4) | ((vgb + 8) as u8));
            } else {
                out.push(0xfe);
                out.push(r);
                out.push(g);
                out.push(b);
            }
        }
        pr = r;
        pg = g;
        pb = b;
    }
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    out
}
