//! Minimal, zero-dependency pure-Rust mDNS (`<hostname>.local`) A-record responder.
//!
//! Binds UDP `0.0.0.0:5353` on the mDNS multicast group `224.0.0.251:5353` so
//! macOS / Linux / Windows hosts resolve `sbm-recovery.local` immediately without
//! requiring `avahi`, `dbus`, or `systemd-resolved`.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

/// Spawn a background mDNS responder thread advertising `<hostname>.local`.
pub fn spawn_responder(hostname: String) {
    let clean = hostname
        .trim()
        .trim_end_matches(".local")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return;
    }
    thread::spawn(move || {
        run_responder(&clean);
    });
}

fn run_responder(host_label: &str) {
    let socket = match bind_mdns_socket() {
        Ok(sock) => sock,
        Err(err) => {
            eprintln!("sbm-cored mdns: bind failed ({err}); skipping built-in mDNS");
            return;
        }
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = socket.set_multicast_loop_v4(false);
    let _ = socket.set_multicast_ttl_v4(255);

    let dest = SocketAddr::V4(SocketAddrV4::new(MDNS_ADDR, MDNS_PORT));
    let mut last_announce = Instant::now() - Duration::from_secs(60);
    let mut last_ip: Option<Ipv4Addr> = None;
    let mut buf = [0u8; 1500];

    eprintln!("sbm-cored mdns: advertising {host_label}.local on 224.0.0.251:5353");

    loop {
        let current_ip = detect_primary_ipv4();
        if let Some(ip) = current_ip {
            let changed = last_ip != Some(ip);
            if changed || last_announce.elapsed() >= Duration::from_secs(10) {
                let pkt = build_a_response(host_label, ip, 120);
                let _ = socket.send_to(&pkt, dest);
                last_ip = Some(ip);
                last_announce = Instant::now();
            }
        }

        if let Ok((len, src)) = socket.recv_from(&mut buf)
            && len >= 12
            && query_matches_host(&buf[..len], host_label)
            && let Some(ip) = current_ip.or_else(detect_primary_ipv4)
        {
            let pkt = build_a_response(host_label, ip, 120);
            let _ = socket.send_to(&pkt, dest);
            // Also reply directly to unicast queriers (e.g. QU queries or legacy resolvers).
            if src.port() != MDNS_PORT {
                let _ = socket.send_to(&pkt, src);
            }
        }
    }
}

fn bind_mdns_socket() -> std::io::Result<UdpSocket> {
    #[cfg(target_os = "linux")]
    {
        use rustix::net::{
            AddressFamily, SocketAddrV4 as RustixV4, SocketFlags, SocketType, bind_v4, socket_with,
            sockopt,
        };
        let fd = socket_with(
            AddressFamily::INET,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        let _ = sockopt::set_socket_reuseaddr(&fd, true);
        let _ = sockopt::set_socket_reuseport(&fd, true);
        bind_v4(&fd, &RustixV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT))
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        let sock = UdpSocket::from(fd);
        let _ = sock.join_multicast_v4(&MDNS_ADDR, &Ipv4Addr::UNSPECIFIED);
        Ok(sock)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT))?;
        let _ = sock.join_multicast_v4(&MDNS_ADDR, &Ipv4Addr::UNSPECIFIED);
        Ok(sock)
    }
}

/// Detect the primary non-loopback IPv4 address of this host.
pub fn detect_primary_ipv4() -> Option<Ipv4Addr> {
    // Fast path: ask the kernel routing table which local source IP reaches LAN/Internet.
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(SocketAddr::V4(v4)) = sock.local_addr()
        && !v4.ip().is_loopback()
        && !v4.ip().is_unspecified()
    {
        return Some(*v4.ip());
    }
    // Fallback: parse `ip -4 -o addr show scope global`.
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "scope", "global"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        while let Some(tok) = parts.next() {
            if tok == "inet"
                && let Some(cidr) = parts.next()
                && let Some(ip_str) = cidr.split('/').next()
                && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                && !ip.is_loopback()
            {
                return Some(ip);
            }
        }
    }
    None
}

/// Build an authoritative mDNS A-record response packet for `<label>.local.`.
pub fn build_a_response(label: &str, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    // Header: ID=0, Flags=0x8400 (QR=1, AA=1), QDCOUNT=0, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    // Name: <label>.local.
    let label_bytes = label.as_bytes();
    pkt.push(label_bytes.len().min(63) as u8);
    pkt.extend_from_slice(&label_bytes[..label_bytes.len().min(63)]);
    pkt.push(5);
    pkt.extend_from_slice(b"local");
    pkt.push(0);
    // TYPE = A (1), CLASS = IN | cache-flush (0x8001)
    pkt.extend_from_slice(&[0x00, 0x01, 0x80, 0x01]);
    // TTL
    pkt.extend_from_slice(&ttl.to_be_bytes());
    // RDLENGTH = 4, RDATA = ipv4
    pkt.extend_from_slice(&[0x00, 0x04]);
    pkt.extend_from_slice(&ip.octets());
    pkt
}

/// Returns true if the DNS query packet asks for `<host_label>.local.` (type A or ANY).
pub fn query_matches_host(pkt: &[u8], host_label: &str) -> bool {
    if pkt.len() < 12 {
        return false;
    }
    // Must be a query (QR bit == 0).
    if pkt[2] & 0x80 != 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let mut off = 12usize;
    let target = format!("{host_label}.local");

    for _ in 0..qdcount {
        let Some((name, next_off)) = read_dns_name(pkt, off) else {
            return false;
        };
        if next_off + 4 > pkt.len() {
            return false;
        }
        let qtype = u16::from_be_bytes([pkt[next_off], pkt[next_off + 1]]);
        off = next_off + 4;
        if (qtype == 1 || qtype == 255) && name.eq_ignore_ascii_case(&target) {
            return true;
        }
    }
    false
}

fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut off = start;
    let mut jumped = false;
    let mut end_off = start;
    let mut steps = 0usize;

    while off < pkt.len() && steps < 64 {
        steps += 1;
        let len = pkt[off];
        if len == 0 {
            if !jumped {
                end_off = off + 1;
            }
            return Some((labels.join("."), end_off));
        }
        if len & 0xC0 == 0xC0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            if !jumped {
                end_off = off + 2;
                jumped = true;
            }
            off = ptr;
            continue;
        }
        let n = len as usize;
        if off + 1 + n > pkt.len() {
            return None;
        }
        let part = std::str::from_utf8(&pkt[off + 1..off + 1 + n]).ok()?;
        labels.push(part.to_string());
        off += 1 + n;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_standard_mdns_a_query_and_builds_valid_response() {
        // Minimal DNS query for "sbm-recovery.local" type A (1) class IN (1)
        let mut q = vec![
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.push(12);
        q.extend_from_slice(b"sbm-recovery");
        q.push(5);
        q.extend_from_slice(b"local");
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        assert!(query_matches_host(&q, "sbm-recovery"));
        assert!(!query_matches_host(&q, "other-host"));

        let resp = build_a_response("sbm-recovery", Ipv4Addr::new(192, 168, 1, 42), 120);
        assert_eq!(&resp[2..4], &[0x84, 0x00]); // QR=1, AA=1
        assert_eq!(&resp[resp.len() - 4..], &[192, 168, 1, 42]);
    }
}
