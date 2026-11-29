use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sbm_runtime::ipc::MIN_BRIGHTNESS_PERCENT;

const BACKLIGHT_CLASS: &str = "/sys/class/backlight";
static INITIALIZED: Mutex<bool> = Mutex::new(false);

struct Panel {
    path: PathBuf,
    max: u32,
    level: u32,
}

impl Panel {
    fn find() -> Option<Self> {
        fs::read_dir(BACKLIGHT_CLASS)
            .ok()?
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                let max = read_level(&path.join("max_brightness"))?;
                let level = read_level(&path.join("brightness"))?;
                if max == 0 || level > max {
                    return None;
                }
                let kind = fs::read_to_string(path.join("type")).unwrap_or_default();
                let priority = match kind.trim() {
                    "raw" => 0,
                    "platform" => 1,
                    "firmware" => 2,
                    _ => 3,
                };
                Some((priority, Self { path, max, level }))
            })
            .min_by(|(a, left), (b, right)| a.cmp(b).then_with(|| left.path.cmp(&right.path)))
            .map(|(_, panel)| panel)
    }

    fn write_level(&mut self, level: u32) -> io::Result<()> {
        if level != self.level {
            fs::write(self.path.join("brightness"), format!("{level}\n"))?;
            self.level = level;
        }
        Ok(())
    }

    fn percent(&self) -> u8 {
        ((u64::from(self.level) * 100 + u64::from(self.max) / 2) / u64::from(self.max)) as u8
    }
}

fn read_level(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn target_level(max: u32, percent: u8) -> u32 {
    ((u64::from(max) * u64::from(percent) + 50) / 100).max(1) as u32
}

pub(super) fn status() -> Option<u8> {
    let mut initialized = INITIALIZED.lock().ok()?;
    let mut panel = Panel::find()?;
    // Drivers can register after the daemon starts. Apply the boot default on first discovery.
    if !*initialized {
        *initialized = true;
        if let Err(err) = panel.write_level(panel.max) {
            eprintln!("Could not set the initial display brightness: {err}");
        }
    }
    Some(panel.percent())
}

pub(super) fn set(percent: u8) -> Result<u8, String> {
    if !(MIN_BRIGHTNESS_PERCENT..=100).contains(&percent) {
        return Err(format!(
            "Brightness must be between {MIN_BRIGHTNESS_PERCENT}% and 100%"
        ));
    }
    let mut initialized = INITIALIZED.lock().map_err(|err| err.to_string())?;
    let mut panel = Panel::find().ok_or("No adjustable display backlight found")?;
    panel
        .write_level(target_level(panel.max, percent))
        .map_err(|err| format!("Could not set display brightness: {err}"))?;
    *initialized = true;
    Ok(panel.percent())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_levels_without_turning_off_the_panel() {
        assert_eq!(target_level(1, 10), 1);
        assert_eq!(target_level(15, 50), 8);
        assert_eq!(target_level(u32::MAX, 100), u32::MAX);
    }
}
