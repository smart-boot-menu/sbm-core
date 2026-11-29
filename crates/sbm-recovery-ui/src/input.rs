//! Safe `/dev/input/event*` + remote browser input multiplexer (zero `unsafe`).
//!
//! Supports:
//! - Standard USB/PS2 mice (`EV_REL` `REL_X`/`REL_Y` + `BTN_LEFT`)
//! - Modern I2C-HID / Synaptics / Elan laptop precision touchpads
//!   (`INPUT_PROP_POINTER` detected via `/sys/class/input/<event>/device/properties`:
//!   relative finger movement, physical clickpad `BTN_LEFT`, and tap-to-click)
//! - Touchscreens & QEMU `usb-tablet` (`EV_ABS` absolute positioning)
//! - Keyboards (`EV_KEY`)
//! - Browser remote input via `/run/sbm/remote-input.jsonl`

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

#[derive(Clone, Debug)]
pub enum UiEvent {
    MouseMoveRel(i32, i32),
    MouseMoveAbs(i32, i32),
    MouseDown,
    RemoteMouseDown,
    MouseUp,
    KeyChar(char),
    KeyBackspace,
    KeyEnter,
    KeyEscape,
    KeyTab,
    KeyUp,
    KeyDown,
    KeyLeft,
    KeyRight,
    KeyF2Shell,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RemoteInputMsg {
    Move { x: i32, y: i32 },
    Click { x: i32, y: i32 },
    Key { key: String },
    Text { text: String },
}

pub fn spawn_input_watchers(tx: Sender<UiEvent>, screen_w: u32, screen_h: u32) {
    // 1. Local Linux /dev/input/event* watcher with fast hotplug rescan (500ms)
    let local_tx = tx.clone();
    thread::spawn(move || {
        let mut opened: HashSet<PathBuf> = HashSet::new();
        loop {
            if let Ok(entries) = fs::read_dir("/dev/input") {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !name.starts_with("event") || opened.contains(&path) {
                        continue;
                    }
                    if let Ok(file) = File::open(&path) {
                        opened.insert(path.clone());
                        let is_touchpad = is_touchpad_event_device(&name);
                        let dev_tx = local_tx.clone();
                        thread::spawn(move || {
                            read_evdev_loop(file, dev_tx, screen_w, screen_h, is_touchpad);
                        });
                    }
                }
            }
            thread::sleep(Duration::from_millis(500));
        }
    });

    // 2. Remote browser input watcher (`/run/sbm/remote-input.jsonl` written by `sbm-cored`)
    thread::spawn(move || {
        let path = PathBuf::from("/run/sbm/remote-input.jsonl");
        let mut offset: u64 = 0;
        loop {
            if let Ok(meta) = fs::metadata(&path) {
                let len = meta.len();
                if len < offset {
                    offset = 0;
                }
                if len > offset
                    && let Ok(mut file) = File::open(&path)
                {
                    use std::io::Seek;
                    if file.seek(std::io::SeekFrom::Start(offset)).is_ok() {
                        let mut reader = BufReader::new(file);
                        let mut line = String::new();
                        while let Ok(n) = reader.read_line(&mut line) {
                            if n == 0 {
                                break;
                            }
                            offset += n as u64;
                            dispatch_remote_line(line.trim(), &tx);
                            line.clear();
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(30));
        }
    });
}

/// Detect laptop touchpads via `/sys/class/input/<eventN>/device/properties`
/// (bit 0 = `INPUT_PROP_POINTER`, bit 2 = `INPUT_PROP_BUTTONPAD`, bit 1 = `INPUT_PROP_DIRECT`)
/// or device name containing `"touchpad"` / `"trackpad"`.
fn is_touchpad_event_device(event_name: &str) -> bool {
    let base = format!("/sys/class/input/{event_name}/device");
    if let Ok(props_txt) = fs::read_to_string(format!("{base}/properties"))
        && let Ok(bits) = u64::from_str_radix(props_txt.trim(), 16)
    {
        // INPUT_PROP_POINTER (0x1) or INPUT_PROP_BUTTONPAD (0x4), and not INPUT_PROP_DIRECT (0x2)
        if (bits & 0x5) != 0 && (bits & 0x2) == 0 {
            return true;
        }
    }
    if let Ok(name) = fs::read_to_string(format!("{base}/name")) {
        let lower = name.to_ascii_lowercase();
        if lower.contains("touchpad") || lower.contains("trackpad") {
            return true;
        }
    }
    false
}

fn dispatch_remote_line(line: &str, tx: &Sender<UiEvent>) {
    if line.is_empty() {
        return;
    }
    let Ok(msg) = serde_json::from_str::<RemoteInputMsg>(line) else {
        return;
    };
    match msg {
        RemoteInputMsg::Move { x, y } => {
            let _ = tx.send(UiEvent::MouseMoveAbs(x, y));
        }
        RemoteInputMsg::Click { x, y } => {
            let _ = tx.send(UiEvent::MouseMoveAbs(x, y));
            let _ = tx.send(UiEvent::RemoteMouseDown);
            let _ = tx.send(UiEvent::MouseUp);
        }
        RemoteInputMsg::Key { key } => match key.as_str() {
            "Enter" => {
                let _ = tx.send(UiEvent::KeyEnter);
            }
            "Backspace" => {
                let _ = tx.send(UiEvent::KeyBackspace);
            }
            "Escape" => {
                let _ = tx.send(UiEvent::KeyEscape);
            }
            "Tab" => {
                let _ = tx.send(UiEvent::KeyTab);
            }
            "ArrowUp" => {
                let _ = tx.send(UiEvent::KeyUp);
            }
            "ArrowDown" => {
                let _ = tx.send(UiEvent::KeyDown);
            }
            "ArrowLeft" => {
                let _ = tx.send(UiEvent::KeyLeft);
            }
            "ArrowRight" => {
                let _ = tx.send(UiEvent::KeyRight);
            }
            "F2" => {
                let _ = tx.send(UiEvent::KeyF2Shell);
            }
            s if s.chars().count() == 1 => {
                if let Some(ch) = s.chars().next() {
                    let _ = tx.send(UiEvent::KeyChar(ch));
                }
            }
            _ => {}
        },
        RemoteInputMsg::Text { text } => {
            for ch in text.chars() {
                let _ = tx.send(UiEvent::KeyChar(ch));
            }
        }
    }
}

fn read_evdev_loop(
    mut file: File,
    tx: Sender<UiEvent>,
    screen_w: u32,
    screen_h: u32,
    is_touchpad: bool,
) {
    // 64-bit Linux `struct input_event` = 24 bytes:
    // tv_sec (i64), tv_usec (i64), type (u16), code (u16), value (i32)
    let mut buf = [0u8; 24];
    let mut shift = false;
    let mut abs_x: Option<i32> = None;
    let mut abs_y: Option<i32> = None;

    // Touchpad relative-tracking state
    let mut finger_down = false;
    let mut prev_tp_x: Option<i32> = None;
    let mut prev_tp_y: Option<i32> = None;
    let mut tap_start: Option<Instant> = None;
    let mut tap_travel: i64 = 0;
    let mut active_slot: i32 = 0;

    const EV_SYN: u16 = 0x00;
    const EV_KEY: u16 = 0x01;
    const EV_REL: u16 = 0x02;
    const EV_ABS: u16 = 0x03;

    const REL_X: u16 = 0x00;
    const REL_Y: u16 = 0x01;
    const ABS_X: u16 = 0x00;
    const ABS_Y: u16 = 0x01;
    const ABS_MT_SLOT: u16 = 0x2f;
    const ABS_MT_POSITION_X: u16 = 0x35;
    const ABS_MT_POSITION_Y: u16 = 0x36;
    const ABS_MT_TRACKING_ID: u16 = 0x39;
    const BTN_LEFT: u16 = 0x110;
    const BTN_TOUCH: u16 = 0x14a;

    while file.read_exact(&mut buf).is_ok() {
        let ev_type = u16::from_le_bytes([buf[16], buf[17]]);
        let code = u16::from_le_bytes([buf[18], buf[19]]);
        let value = i32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);

        match ev_type {
            EV_REL => match code {
                REL_X => {
                    let _ = tx.send(UiEvent::MouseMoveRel(value, 0));
                }
                REL_Y => {
                    let _ = tx.send(UiEvent::MouseMoveRel(0, value));
                }
                _ => {}
            },
            EV_ABS => match code {
                ABS_MT_SLOT => active_slot = value,
                ABS_MT_TRACKING_ID if is_touchpad && active_slot == 0 => {
                    if value >= 0 {
                        if !finger_down {
                            finger_down = true;
                            prev_tp_x = None;
                            prev_tp_y = None;
                            tap_start = Some(Instant::now());
                            tap_travel = 0;
                        }
                    } else if finger_down {
                        if let Some(t0) = tap_start.take()
                            && t0.elapsed() < Duration::from_millis(220)
                            && tap_travel < 55
                        {
                            let _ = tx.send(UiEvent::MouseDown);
                            let _ = tx.send(UiEvent::MouseUp);
                        }
                        finger_down = false;
                        prev_tp_x = None;
                        prev_tp_y = None;
                    }
                }
                ABS_X => abs_x = Some(value),
                ABS_Y => abs_y = Some(value),
                ABS_MT_POSITION_X if active_slot == 0 => abs_x = Some(value),
                ABS_MT_POSITION_Y if active_slot == 0 => abs_y = Some(value),
                _ => {}
            },
            EV_SYN => {
                if is_touchpad {
                    if finger_down && (abs_x.is_some() || abs_y.is_some()) {
                        let cur_x = abs_x.or(prev_tp_x);
                        let cur_y = abs_y.or(prev_tp_y);
                        if let (Some(cx), Some(cy), Some(px), Some(py)) =
                            (cur_x, cur_y, prev_tp_x, prev_tp_y)
                        {
                            let raw_dx = cx - px;
                            let raw_dy = cy - py;
                            // Ignore huge palm/contact jumps
                            if raw_dx.abs() < 600 && raw_dy.abs() < 600 {
                                tap_travel += raw_dx.abs() as i64 + raw_dy.abs() as i64;
                                // Scale typical ~3200x2000 precision touchpad units to smooth cursor pixels
                                let dx = (raw_dx * 2) / 3;
                                let dy = (raw_dy * 2) / 3;
                                if dx != 0 || dy != 0 {
                                    let _ = tx.send(UiEvent::MouseMoveRel(dx, dy));
                                }
                            }
                        }
                        if cur_x.is_some() {
                            prev_tp_x = cur_x;
                        }
                        if cur_y.is_some() {
                            prev_tp_y = cur_y;
                        }
                    }
                    abs_x = None;
                    abs_y = None;
                } else if let (Some(ax), Some(ay)) = (abs_x.take(), abs_y.take()) {
                    // Direct touchscreen / QEMU usb-tablet (0..32767)
                    let sx = ((ax as i64 * screen_w as i64) / 32767).clamp(0, screen_w as i64 - 1)
                        as i32;
                    let sy = ((ay as i64 * screen_h as i64) / 32767).clamp(0, screen_h as i64 - 1)
                        as i32;
                    let _ = tx.send(UiEvent::MouseMoveAbs(sx, sy));
                }
            }
            EV_KEY => {
                if code == 42 || code == 54 {
                    shift = value != 0;
                    continue;
                }
                if code == BTN_LEFT {
                    let _ = tx.send(if value != 0 {
                        UiEvent::MouseDown
                    } else {
                        UiEvent::MouseUp
                    });
                    continue;
                }
                if code == BTN_TOUCH {
                    if is_touchpad {
                        if value != 0 {
                            if !finger_down {
                                finger_down = true;
                                prev_tp_x = None;
                                prev_tp_y = None;
                                tap_start = Some(Instant::now());
                                tap_travel = 0;
                            }
                        } else if finger_down {
                            if let Some(t0) = tap_start.take()
                                && t0.elapsed() < Duration::from_millis(220)
                                && tap_travel < 55
                            {
                                let _ = tx.send(UiEvent::MouseDown);
                                let _ = tx.send(UiEvent::MouseUp);
                            }
                            finger_down = false;
                            prev_tp_x = None;
                            prev_tp_y = None;
                        }
                    } else {
                        let _ = tx.send(if value != 0 {
                            UiEvent::MouseDown
                        } else {
                            UiEvent::MouseUp
                        });
                    }
                    continue;
                }
                if value == 0 {
                    continue;
                }
                match code {
                    1 => {
                        let _ = tx.send(UiEvent::KeyEscape);
                    }
                    14 => {
                        let _ = tx.send(UiEvent::KeyBackspace);
                    }
                    15 => {
                        let _ = tx.send(UiEvent::KeyTab);
                    }
                    28 | 96 => {
                        let _ = tx.send(UiEvent::KeyEnter);
                    }
                    60 => {
                        let _ = tx.send(UiEvent::KeyF2Shell);
                    }
                    103 => {
                        let _ = tx.send(UiEvent::KeyUp);
                    }
                    108 => {
                        let _ = tx.send(UiEvent::KeyDown);
                    }
                    105 => {
                        let _ = tx.send(UiEvent::KeyLeft);
                    }
                    106 => {
                        let _ = tx.send(UiEvent::KeyRight);
                    }
                    _ => {
                        if let Some(ch) = linux_keycode_to_char(code, shift) {
                            let _ = tx.send(UiEvent::KeyChar(ch));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn linux_keycode_to_char(code: u16, shift: bool) -> Option<char> {
    let pair = match code {
        2 => ('1', '!'),
        3 => ('2', '@'),
        4 => ('3', '#'),
        5 => ('4', '$'),
        6 => ('5', '%'),
        7 => ('6', '^'),
        8 => ('7', '&'),
        9 => ('8', '*'),
        10 => ('9', '('),
        11 => ('0', ')'),
        12 => ('-', '_'),
        13 => ('=', '+'),
        16 => ('q', 'Q'),
        17 => ('w', 'W'),
        18 => ('e', 'E'),
        19 => ('r', 'R'),
        20 => ('t', 'T'),
        21 => ('y', 'Y'),
        22 => ('u', 'U'),
        23 => ('i', 'I'),
        24 => ('o', 'O'),
        25 => ('p', 'P'),
        26 => ('[', '{'),
        27 => (']', '}'),
        30 => ('a', 'A'),
        31 => ('s', 'S'),
        32 => ('d', 'D'),
        33 => ('f', 'F'),
        34 => ('g', 'G'),
        35 => ('h', 'H'),
        36 => ('j', 'J'),
        37 => ('k', 'K'),
        38 => ('l', 'L'),
        39 => (';', ':'),
        40 => ('\'', '"'),
        41 => ('`', '~'),
        43 => ('\\', '|'),
        44 => ('z', 'Z'),
        45 => ('x', 'X'),
        46 => ('c', 'C'),
        47 => ('v', 'V'),
        48 => ('b', 'B'),
        49 => ('n', 'N'),
        50 => ('m', 'M'),
        51 => (',', '<'),
        52 => ('.', '>'),
        53 => ('/', '?'),
        57 => (' ', ' '),
        _ => return None,
    };
    Some(if shift { pair.1 } else { pair.0 })
}
