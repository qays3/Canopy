use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

pub fn synth_packet(
    source: SocketAddr,
    destination: SocketAddr,
    transport: Transport,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (source.ip(), destination.ip()) else {
        return None;
    };
    let header = match transport {
        Transport::Tcp => tcp_header(source.port(), destination.port(), payload.len()),
        Transport::Udp => udp_header(source.port(), destination.port(), payload),
    };
    let total = 20 + header.len() + payload.len();
    if total > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.push(0x45);
    out.push(0);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0x4000u16.to_be_bytes());
    out.push(64);
    out.push(match transport {
        Transport::Tcp => 6,
        Transport::Udp => 17,
    });
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    let checksum = ones_complement(&out[..20]);
    out[10..12].copy_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    Some(out)
}

pub fn loopback_pair(port: u16) -> (SocketAddr, SocketAddr) {
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    (local, local)
}

fn tcp_header(source_port: u16, destination_port: u16, payload_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&source_port.to_be_bytes());
    out.extend_from_slice(&destination_port.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.push(0x50);
    out.push(0x18);
    out.extend_from_slice(&64240u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    let _ = payload_len;
    out
}

fn udp_header(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&source_port.to_be_bytes());
    out.extend_from_slice(&destination_port.to_be_bytes());
    out.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

fn ones_complement(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in bytes.chunks(2) {
        let word = match pair {
            [high, low] => u16::from_be_bytes([*high, *low]) as u32,
            [high] => u16::from_be_bytes([*high, 0]) as u32,
            _ => 0,
        };
        sum += word;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 5)), port)
    }

    #[test]
    fn a_tcp_frame_has_a_valid_header_checksum() {
        let packet =
            synth_packet(addr(50000), addr(80), Transport::Tcp, b"GET / HTTP/1.1").unwrap();
        assert_eq!(packet[0], 0x45);
        assert_eq!(packet[9], 6);
        assert_eq!(ones_complement(&packet[..20]), 0);
    }

    #[test]
    fn the_total_length_field_matches_the_buffer() {
        let payload = vec![0xAB; 300];
        let packet = synth_packet(addr(53), addr(53), Transport::Udp, &payload).unwrap();
        let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        assert_eq!(total, packet.len());
        assert_eq!(packet[9], 17);
    }

    #[test]
    fn version_six_addresses_are_skipped() {
        let v6 = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 80);
        assert!(synth_packet(v6, v6, Transport::Tcp, b"x").is_none());
    }
}
