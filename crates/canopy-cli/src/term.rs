use canopy_core::{Event, EventKind, StatsSnapshot};
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static COLOR: AtomicBool = AtomicBool::new(false);

pub fn set_color(on: bool) {
    COLOR.store(on, Ordering::Relaxed);
}

pub fn color_enabled() -> bool {
    COLOR.load(Ordering::Relaxed)
}

pub fn decide_color(no_color: bool, json: bool) -> bool {
    if no_color || json {
        return false;
    }
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const BLUE: &str = "\x1b[34m";
const MAGENTA: &str = "\x1b[35m";
const CYAN: &str = "\x1b[36m";
const GREY: &str = "\x1b[90m";
const PURPLE: &str = "\x1b[38;5;141m";
const LEAF: &str = "\x1b[38;5;78m";

fn paint(code: &str, text: &str) -> String {
    if color_enabled() {
        format!("{code}{text}{RESET}")
    } else {
        text.to_string()
    }
}

fn dim(text: &str) -> String {
    paint(DIM, text)
}

fn bold(text: &str) -> String {
    paint(BOLD, text)
}

#[cfg(windows)]
pub fn enable_ansi() {
    use std::os::raw::c_void;
    extern "system" {
        fn GetStdHandle(nstdhandle: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0u32;
        if GetConsoleMode(handle, &mut mode) != 0 {
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

#[cfg(not(windows))]
pub fn enable_ansi() {}

const LOGO: [&str; 6] = [
    " ██████╗ █████╗ ███╗   ██╗ ██████╗ ██████╗ ██╗   ██╗",
    "██╔════╝██╔══██╗████╗  ██║██╔═══██╗██╔══██╗╚██╗ ██╔╝",
    "██║     ███████║██╔██╗ ██║██║   ██║██████╔╝ ╚████╔╝ ",
    "██║     ██╔══██║██║╚██╗██║██║   ██║██╔═══╝   ╚██╔╝  ",
    "╚██████╗██║  ██║██║ ╚████║╚██████╔╝██║        ██║   ",
    " ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝        ╚═╝   ",
];

const SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

pub fn banner(version: &str, animate: bool) {
    let out = std::io::stdout();
    let mut lock = out.lock();
    let _ = writeln!(lock);
    for line in LOGO {
        let _ = writeln!(lock, "  {}", paint(PURPLE, line));
        let _ = lock.flush();
        if animate {
            std::thread::sleep(Duration::from_millis(55));
        }
    }
    let rule: String = "═".repeat(51);
    if animate {
        let mut grown = String::new();
        for ch in rule.chars() {
            grown.push(ch);
            let _ = write!(lock, "\r  {}", paint(PURPLE, &grown));
            let _ = lock.flush();
            std::thread::sleep(Duration::from_millis(6));
        }
        let _ = writeln!(lock);
    } else {
        let _ = writeln!(lock, "  {}", paint(PURPLE, &rule));
    }
    let tag = format!("  canopy {version}  fake internet for malware analysis labs");
    let _ = writeln!(lock, "{}", dim(&tag));
    let _ = writeln!(lock);
    if animate {
        for i in 0..16 {
            let frame = paint(PURPLE, SPINNER[i % SPINNER.len()]);
            let _ = write!(lock, "\r  {frame} arming fake network");
            let _ = lock.flush();
            std::thread::sleep(Duration::from_millis(55));
        }
        let _ = write!(lock, "\r  {} network ready          \n\n", paint(LEAF, "*"));
        let _ = lock.flush();
    }
}

fn service_color(service: &str) -> &'static str {
    match service {
        "dns" => CYAN,
        "http" => GREEN,
        "https" => MAGENTA,
        "smtp" => YELLOW,
        "ftp" => BLUE,
        "irc" => PURPLE,
        "imap" | "pop3" => CYAN,
        "tftp" => BLUE,
        "forward" => YELLOW,
        "canopy" => LEAF,
        _ => GREY,
    }
}

fn tag_for(event: &Event) -> (&'static str, &'static str) {
    match event.kind {
        EventKind::Listening => ("up", GREEN),
        EventKind::Connection => ("conn", CYAN),
        EventKind::DnsQuery => ("dns", CYAN),
        EventKind::HttpRequest => ("req", GREEN),
        EventKind::MailMessage => ("mail", YELLOW),
        EventKind::FileTransfer => ("file", MAGENTA),
        EventKind::IrcLine => ("irc", PURPLE),
        EventKind::RawPayload => ("raw", GREY),
        EventKind::TlsHandshake => ("tls", MAGENTA),
        EventKind::Detection => ("HIT", YELLOW),
        EventKind::Error => ("err", RED),
    }
}

fn clock(ts: &str) -> String {
    match (ts.find('T'), ts.find('.')) {
        (Some(t), Some(dot)) if dot > t => ts[t + 1..dot].to_string(),
        (Some(t), None) => {
            let rest = &ts[t + 1..];
            rest.split(['+', 'Z']).next().unwrap_or(rest).to_string()
        }
        _ => ts.to_string(),
    }
}

pub fn render_event(event: &Event, color: bool) -> String {
    let prev = color_enabled();
    set_color(color);
    let time = dim(&clock(&event.ts));
    let (tag, tag_color) = tag_for(event);
    let service = {
        let padded = format!("{:<5}", event.service);
        paint(service_color(&event.service), &padded)
    };
    let tag_cell = paint(tag_color, &format!("{tag:<5}"));
    let mut detail = event.summary.clone();
    if let Some(host) = event.data.get("host").and_then(|v| v.as_str()) {
        if !host.is_empty() && !detail.contains(host) {
            detail.push_str(&dim(&format!("  ({host})")));
        }
    }
    if let Some(path) = event.data.get("path").and_then(|v| v.as_str()) {
        detail.push_str(&dim(&format!("  {path}")));
    }
    if let Some(bytes) = event.data.get("bytes_in").and_then(|v| v.as_u64()) {
        if event.kind == EventKind::FileTransfer {
            detail.push_str(&dim(&format!("  {}", human_bytes(bytes))));
        }
    }
    let line = format!("  {time}  {service} {tag_cell}  {detail}");
    set_color(prev);
    line
}

pub fn hexdump(bytes: &[u8], limit: usize) -> String {
    let take = bytes.len().min(limit);
    let mut out = String::new();
    for (row, chunk) in bytes[..take].chunks(16).enumerate() {
        let offset = row * 16;
        let mut hex = String::new();
        let mut ascii = String::new();
        for (i, byte) in chunk.iter().enumerate() {
            hex.push_str(&format!("{byte:02x} "));
            if i == 7 {
                hex.push(' ');
            }
            let c = *byte;
            ascii.push(if (0x20..0x7f).contains(&c) { c as char } else { '.' });
        }
        let line = format!("    {offset:08x}  {hex:<49} |{ascii}|");
        out.push_str(&paint(GREY, &line));
        out.push('\n');
    }
    if bytes.len() > take {
        let more = format!("    ... {} more bytes", bytes.len() - take);
        out.push_str(&paint(GREY, &more));
        out.push('\n');
    }
    out
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn ticker_line(snapshot: &StatsSnapshot) -> String {
    let prev = color_enabled();
    set_color(color_enabled());
    let host = snapshot
        .top_hosts
        .first()
        .map(|(h, n)| format!("{h} x{n}"))
        .unwrap_or_else(|| "none".to_string());
    let body = format!(
        "live  conn {}  pkts {}  loot {}  in {}  top {}",
        snapshot.connections,
        snapshot.packets,
        snapshot.artifacts,
        human_bytes(snapshot.bytes_in),
        host
    );
    set_color(prev);
    format!("  {}", paint(PURPLE, &body))
}

pub fn summary_block(snapshot: &StatsSnapshot, capture_on: bool) -> String {
    let mut out = String::new();
    out.push('\n');
    out.push_str(&format!("  {}\n", bold(&paint(LEAF, "canopy session summary"))));
    out.push_str(&format!("  {}\n", dim(&"-".repeat(34))));
    let mut rows = vec![
        ("connections", snapshot.connections.to_string()),
        ("bytes captured", human_bytes(snapshot.bytes_in)),
    ];
    if capture_on {
        rows.push(("pcap packets", snapshot.packets.to_string()));
    }
    rows.push(("loot artifacts", snapshot.artifacts.to_string()));
    for (label, value) in rows {
        let cell = format!("{label:<16}");
        out.push_str(&format!("  {}{}\n", dim(&cell), bold(&value)));
    }
    if !snapshot.events_by_service.is_empty() {
        out.push_str(&format!("  {}\n", dim("by service")));
        for (service, count) in &snapshot.events_by_service {
            let name = paint(service_color(service), &format!("{service:<8}"));
            out.push_str(&format!("    {name}{count}\n"));
        }
    }
    if !snapshot.top_hosts.is_empty() {
        out.push_str(&format!("  {}\n", dim("top hosts")));
        for (host, count) in snapshot.top_hosts.iter().take(5) {
            out.push_str(&format!("    {:<30}{count}\n", host));
        }
    }
    out
}
