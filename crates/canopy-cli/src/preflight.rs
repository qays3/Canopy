use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};

#[derive(Debug, Clone)]
pub struct Conflict {
    pub port: u16,
    pub proto: &'static str,
    pub pid: u32,
    pub process: String,
}

pub fn find(ports_tcp: &[u16], ports_udp: &[u16]) -> Vec<Conflict> {
    let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let Ok(sockets) = netstat2::get_sockets_info(af, proto) else {
        return Vec::new();
    };
    let names = process_names();
    let mut seen = BTreeMap::new();
    for info in sockets {
        let (port, proto, listening) = match &info.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                (tcp.local_port, "tcp", tcp.state == netstat2::TcpState::Listen)
            }
            ProtocolSocketInfo::Udp(udp) => (udp.local_port, "udp", true),
        };
        if !listening {
            continue;
        }
        let wanted = (proto == "tcp" && ports_tcp.contains(&port))
            || (proto == "udp" && ports_udp.contains(&port));
        if !wanted {
            continue;
        }
        let pid = info.associated_pids.first().copied().unwrap_or(0);
        let process = names.get(&pid).cloned().unwrap_or_else(|| "?".to_string());
        seen.entry((port, proto)).or_insert(Conflict { port, proto, pid, process });
    }
    seen.into_values().collect()
}

pub fn print(conflicts: &[Conflict]) {
    eprintln!("These ports are already in use:");
    eprintln!("  {:<6} {:<5} {:<8} process", "port", "proto", "pid");
    for c in conflicts {
        eprintln!("  {:<6} {:<5} {:<8} {}", c.port, c.proto, c.pid, c.process);
    }
}

pub fn prompt_yes() -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("Kill them and continue? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

pub fn kill(conflicts: &[Conflict]) -> usize {
    let mut system = sysinfo::System::new();
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut killed = 0;
    let mut pids: Vec<u32> = conflicts.iter().map(|c| c.pid).filter(|p| *p != 0).collect();
    pids.sort_unstable();
    pids.dedup();
    for pid in pids {
        if let Some(proc) = system.process(sysinfo::Pid::from_u32(pid)) {
            if proc.kill() {
                killed += 1;
            }
        }
    }
    killed
}

fn process_names() -> BTreeMap<u32, String> {
    let mut system = sysinfo::System::new();
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    system
        .processes()
        .iter()
        .map(|(pid, proc)| (pid.as_u32(), proc.name().to_string_lossy().to_string()))
        .collect()
}
