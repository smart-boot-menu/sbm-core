//! Built-in Browser Remote Screen (`GET /screen`, `GET /v1/screen/frame`,
//! `POST /v1/screen/input`) and Opt-In Desktop extension (`POST /v1/extensions/desktop`)
//! for Recovery Linux.
//!
//! Zero Wayland, zero X11, zero VNC daemon: streams compact QOI frames written
//! by `sbm-recovery-ui` (`/run/sbm/ui/screen.qoi`) to any modern web browser and
//! forwards pointer/keyboard events back via `/run/sbm/remote-input.jsonl`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::TcpStream;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::sync::Mutex;

use serde_json::{Value, json};

const SCREEN_QOI_PATH: &str = "/run/sbm/ui/screen.qoi";
const SCREEN_CLIENT_PING_PATH: &str = "/run/sbm/screen-client.ts";
const REMOTE_INPUT_PATH: &str = "/run/sbm/remote-input.jsonl";
static REMOTE_INPUT_LOCK: Mutex<()> = Mutex::new(());

pub fn write_raw_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

pub fn serve_screen_html(stream: &mut TcpStream, hostname: &str, version: &str) {
    let scheme = if crate::read_appearance().is_some_and(|appearance| !appearance.dark) {
        "light"
    } else {
        "dark"
    };
    let html = SCREEN_HTML
        .replace("__SBM_HOST__", &html_escape(hostname))
        .replace("__SBM_VER__", &html_escape(version))
        .replace("__SBM_SCHEME__", scheme);
    write_raw_response(
        stream,
        200,
        "OK",
        "text/html; charset=utf-8",
        html.as_bytes(),
    );
}

pub fn serve_screen_frame(stream: &mut TcpStream) {
    let _ = open_shared_runtime(SCREEN_CLIENT_PING_PATH, OpenOptions::new().write(true))
        .and_then(|mut file| file.write_all(b"1"));
    match read_screen_frame() {
        Ok(bytes) if bytes.len() >= 22 && &bytes[0..4] == b"qoif" => {
            write_raw_response(stream, 200, "OK", "application/octet-stream", &bytes);
        }
        _ => {
            let msg = br#"{"error":"recovery GUI frame not yet available"}"#;
            write_raw_response(stream, 503, "Service Unavailable", "application/json", msg);
        }
    }
}

fn read_screen_frame() -> io::Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags, open};
    // The UI owns the screenshot directory. Open only a regular file there.
    let fd = open(
        SCREEN_QOI_PATH,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "screenshot is not a regular file",
        ));
    }
    let max_qoi_bytes = 22 + 7680 * 4320 * 4;
    sbm_component_boot::fsutil::read_bounded_from(file, max_qoi_bytes)
}

fn open_shared_runtime(path: &str, options: &mut OpenOptions) -> io::Result<File> {
    let file = options.create(true).mode(0o640).open(path)?;
    let metadata = file.metadata()?;
    if metadata.mode() & 0o777 != 0o640 {
        file.set_permissions(fs::Permissions::from_mode(0o640))?;
    }
    if let Some(gid) = crate::group_gid("sbm")
        && metadata.gid() != gid
    {
        chown(path, Some(0), Some(gid))?;
    }
    Ok(file)
}

pub fn accept_screen_input(body: &[u8]) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("invalid input JSON: {e}"))?;
    let kind = v
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `type` field".to_string())?;
    if !matches!(kind, "move" | "click" | "key" | "text") {
        return Err(format!("unsupported input type `{kind}`"));
    }
    let mut line = serde_json::to_string(&v).map_err(|e| e.to_string())?;
    line.push('\n');
    let _guard = REMOTE_INPUT_LOCK
        .lock()
        .map_err(|_| "remote input queue is unavailable")?;
    // Cap log size so long sessions never accumulate unbounded tmpfs bytes.
    if let Ok(meta) = fs::metadata(REMOTE_INPUT_PATH)
        && meta.len() > 256 * 1024
    {
        let _ = fs::write(REMOTE_INPUT_PATH, "");
    }
    let mut f = open_shared_runtime(REMOTE_INPUT_PATH, OpenOptions::new().append(true))
        .map_err(|e| format!("failed to write remote input queue: {e}"))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("failed to append remote input: {e}"))?;
    Ok(json!({ "ok": true, "queued": kind }))
}

pub fn trigger_install_desktop() -> Result<Value, String> {
    crate::install_desktop().map_err(|(message, _)| message)?;
    Ok(json!({
        "ok": true,
        "status": "started",
        "log": "/run/sbm/install-desktop.log",
    }))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const SCREEN_HTML: &str = r#"<!doctype html>
<html lang="en" data-scheme="__SBM_SCHEME__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recovery Linux — Remote Screen (__SBM_HOST__.local)</title>
<style>
  :root { color-scheme: dark; --bg:#000; --panel:#111; --card:#161616; --line:#3a3a3a; --text:#fff; --muted:#a3a3a3; --dim:#737373; }
  :root[data-scheme="light"] { color-scheme: light; --bg:#fff; --panel:#f7f7f7; --card:#fff; --line:#d4d4d4; --text:#000; --muted:#5c5c5c; --dim:#737373; }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, sans-serif; display: flex; flex-direction: column; height: 100vh; overflow: hidden; }
  header { display: flex; align-items: center; gap: 12px; padding: 10px 16px; background: var(--panel); border-bottom: 1px solid var(--line); font-size: 13px; }
  .badge { padding: 3px 9px; border-radius: 999px; font-weight: 600; background: var(--card); color: var(--text); border: 1px solid var(--line); }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: #e6b450; display: inline-block; }
  .dot.ok { background: #3ddc97; }
  .dot.err { background: #ff5d5d; }
  .spacer { flex: 1; }
  button { background: var(--card); color: var(--text); border: 1px solid var(--line); border-radius: 7px; padding: 6px 12px; cursor: pointer; font-size: 13px; }
  button:hover { background: var(--panel); border-color: var(--text); }
  button.danger:hover { border-color: #ff5d5d; color: #ff5d5d; }
  main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 12px; overflow: hidden; position: relative; }
  canvas { max-width: 100%; max-height: 100%; border-radius: 10px; border: 1px solid var(--line); cursor: crosshair; background: var(--bg); outline: none; }
  #authOverlay { position: absolute; inset: 0; background: color-mix(in srgb, var(--bg) 92%, transparent); display: none; align-items: center; justify-content: center; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 24px; width: min(440px, 92vw); }
  .card h2 { margin: 0 0 8px; font-size: 18px; }
  .card p { margin: 0 0 14px; color: var(--muted); font-size: 13px; line-height: 1.5; }
  input { width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--line); background: var(--bg); color: var(--text); font-family: monospace; margin-bottom: 12px; }
</style>
</head>
<body>
<header>
  <span class="dot" id="dot"></span>
  <strong>Recovery Linux</strong>
  <span class="badge">__SBM_HOST__.local · __SBM_VER__</span>
  <span id="status" style="color:var(--muted)">Connecting…</span>
  <span class="spacer"></span>
  <span id="fps" style="color:var(--dim);font-family:monospace"></span>
  <button id="btnDesktop" title="Download & launch opt-in full desktop + GParted into RAM">Opt-In Desktop / GParted</button>
  <button id="btnReboot" class="danger">Reboot</button>
</header>
<main>
  <canvas id="screen" width="1280" height="720" tabindex="0"></canvas>
  <div id="authOverlay">
    <div class="card">
      <h2>Recovery Linux Remote Screen</h2>
      <p>Enter the LAN bearer token from <code>SBM Manager</code> (or open via <code>sbm-manager-cli remote screen</code>).</p>
      <input id="tokenInput" type="password" placeholder="Bearer token" autocomplete="off">
      <button id="tokenSubmit" style="width:100%">Connect to Screen</button>
    </div>
  </div>
</main>
<script>
(() => {
  const canvas = document.getElementById('screen');
  const ctx = canvas.getContext('2d');
  const dot = document.getElementById('dot');
  const statusEl = document.getElementById('status');
  const fpsEl = document.getElementById('fps');
  const overlay = document.getElementById('authOverlay');
  const tokenInput = document.getElementById('tokenInput');

  const params = new URLSearchParams(location.search);
  let token = params.get('token') || sessionStorage.getItem('sbm_token') || '';
  if (params.has('token')) {
    sessionStorage.setItem('sbm_token', token);
    history.replaceState(null, '', '/screen');
  }

  function decodeQoi(buf) {
    const u8 = new Uint8Array(buf);
    if (u8.length < 22 || u8[0] !== 113 || u8[1] !== 111 || u8[2] !== 105 || u8[3] !== 102) return null;
    const w = ((u8[4] << 24) | (u8[5] << 16) | (u8[6] << 8) | u8[7]) >>> 0;
    const h = ((u8[8] << 24) | (u8[9] << 16) | (u8[10] << 8) | u8[11]) >>> 0;
    const out = new Uint8ClampedArray(w * h * 4);
    const index = new Uint8Array(64 * 4);
    let r = 0, g = 0, b = 0, a = 255, run = 0, p = 14;
    const end = u8.length - 8;
    for (let px = 0; px < out.length; px += 4) {
      if (run > 0) {
        run--;
      } else if (p < end) {
        const b1 = u8[p++];
        if (b1 === 0xfe) {
          r = u8[p++]; g = u8[p++]; b = u8[p++];
        } else if (b1 === 0xff) {
          r = u8[p++]; g = u8[p++]; b = u8[p++]; a = u8[p++];
        } else if ((b1 & 0xc0) === 0x00) {
          const i = (b1 & 0x3f) * 4;
          r = index[i]; g = index[i+1]; b = index[i+2]; a = index[i+3];
        } else if ((b1 & 0xc0) === 0x40) {
          r = (r + ((b1 >> 4) & 3) - 2) & 255;
          g = (g + ((b1 >> 2) & 3) - 2) & 255;
          b = (b + (b1 & 3) - 2) & 255;
        } else if ((b1 & 0xc0) === 0x80) {
          const b2 = u8[p++];
          const vg = (b1 & 0x3f) - 32;
          r = (r + vg - 8 + ((b2 >> 4) & 15)) & 255;
          g = (g + vg) & 255;
          b = (b + vg - 8 + (b2 & 15)) & 255;
        } else {
          run = b1 & 0x3f;
        }
        const i = ((r * 3 + g * 5 + b * 7 + a * 11) & 63) * 4;
        index[i] = r; index[i+1] = g; index[i+2] = b; index[i+3] = a;
      }
      out[px] = r; out[px+1] = g; out[px+2] = b; out[px+3] = a;
    }
    return { w, h, data: out };
  }

  let frames = 0, lastFpsTs = performance.now();
  async function pollLoop() {
    while (true) {
      if (!token) {
        overlay.style.display = 'flex';
        await new Promise(r => setTimeout(r, 250));
        continue;
      }
      try {
        const resp = await fetch('/v1/screen/frame', {
          headers: { 'Authorization': 'Bearer ' + token },
          cache: 'no-store'
        });
        if (resp.status === 401) {
          token = '';
          sessionStorage.removeItem('sbm_token');
          dot.className = 'dot err';
          statusEl.textContent = 'Unauthorized — enter token';
          overlay.style.display = 'flex';
          await new Promise(r => setTimeout(r, 300));
          continue;
        }
        if (resp.ok) {
          const decoded = decodeQoi(await resp.arrayBuffer());
          if (decoded) {
            if (canvas.width !== decoded.w || canvas.height !== decoded.h) {
              canvas.width = decoded.w;
              canvas.height = decoded.h;
            }
            ctx.putImageData(new ImageData(decoded.data, decoded.w, decoded.h), 0, 0);
            dot.className = 'dot ok';
            statusEl.textContent = decoded.w + '×' + decoded.h + ' live';
            frames++;
            const now = performance.now();
            if (now - lastFpsTs >= 1000) {
              fpsEl.textContent = Math.round(frames * 1000 / (now - lastFpsTs)) + ' FPS';
              frames = 0;
              lastFpsTs = now;
            }
          }
        } else {
          dot.className = 'dot';
          statusEl.textContent = 'Waiting for Recovery UI…';
        }
      } catch (_) {
        dot.className = 'dot err';
        statusEl.textContent = 'Reconnecting…';
        await new Promise(r => setTimeout(r, 500));
      }
      await new Promise(r => setTimeout(r, 75));
    }
  }

  function sendInput(payload) {
    if (!token) return;
    fetch('/v1/screen/input', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).catch(() => {});
  }

  function toCanvasCoords(ev) {
    const r = canvas.getBoundingClientRect();
    const x = Math.round((ev.clientX - r.left) * (canvas.width / r.width));
    const y = Math.round((ev.clientY - r.top) * (canvas.height / r.height));
    return { x: Math.max(0, Math.min(canvas.width - 1, x)), y: Math.max(0, Math.min(canvas.height - 1, y)) };
  }

  let lastMove = 0;
  canvas.addEventListener('mousemove', ev => {
    const now = performance.now();
    if (now - lastMove < 40) return;
    lastMove = now;
    const { x, y } = toCanvasCoords(ev);
    sendInput({ type: 'move', x, y });
  });
  canvas.addEventListener('mousedown', ev => {
    canvas.focus();
    const { x, y } = toCanvasCoords(ev);
    sendInput({ type: 'click', x, y });
  });
  canvas.addEventListener('keydown', ev => {
    if (ev.metaKey || ev.ctrlKey) return;
    ev.preventDefault();
    sendInput({ type: 'key', key: ev.key });
  });

  document.getElementById('tokenSubmit').onclick = () => {
    token = tokenInput.value.trim();
    if (token) {
      sessionStorage.setItem('sbm_token', token);
      overlay.style.display = 'none';
    }
  };
  tokenInput.addEventListener('keydown', ev => {
    if (ev.key === 'Enter') document.getElementById('tokenSubmit').click();
  });

  document.getElementById('btnDesktop').onclick = async () => {
    if (!token) return;
    statusEl.textContent = 'Starting opt-in Desktop + GParted download…';
    const r = await fetch('/v1/extensions/desktop', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + token }
    });
    const j = await r.json().catch(() => ({}));
    statusEl.textContent = j.ok ? 'Desktop installer started (see Logs tab)' : (j.error || 'Failed');
  };
  document.getElementById('btnReboot').onclick = async () => {
    if (!token || !confirm('Reboot this Recovery Linux machine now?')) return;
    await fetch('/v1/reboot', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } });
    statusEl.textContent = 'Rebooting…';
  };

  pollLoop();
})();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_neutralizes_tags() {
        assert_eq!(html_escape("a<b&\"c>"), "a&lt;b&amp;&quot;c&gt;");
    }

    #[test]
    fn screen_html_contains_qoi_decoder_and_input_endpoint() {
        assert!(SCREEN_HTML.contains("decodeQoi"));
        assert!(SCREEN_HTML.contains("/v1/screen/frame"));
        assert!(SCREEN_HTML.contains("/v1/screen/input"));
        assert!(SCREEN_HTML.contains("/v1/extensions/desktop"));
    }
}
