use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsReply {
    Answer(IpAddr),
    NxDomain,
    Forward,
}

pub fn parse_query_name(packet: &[u8]) -> Option<String> {
    if packet.len() < 13 {
        return None;
    }
    let mut labels = Vec::new();
    let mut offset = 12;
    loop {
        let len = *packet.get(offset)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        offset += 1;
        let end = offset + len;
        let label = packet.get(offset..end)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        offset = end;
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

pub fn answer_for(
    host: &str,
    rules: &canopy_core::RuleSet,
    default: IpAddr,
    local: bool,
) -> DnsReply {
    if let Some(rule) = rules.dns_for(host) {
        if rule.nxdomain {
            return DnsReply::NxDomain;
        }
        if let Some(answer) = rule.answer {
            return DnsReply::Answer(answer);
        }
    }
    if local {
        DnsReply::Answer(default)
    } else {
        DnsReply::Forward
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canopy_core::{DnsRule, RuleSet};
    use std::net::Ipv4Addr;

    fn query(name: &str) -> Vec<u8> {
        let mut packet = vec![0u8; 12];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&[0, 1, 0, 1]);
        packet
    }

    #[test]
    fn a_query_name_is_read_back() {
        assert_eq!(parse_query_name(&query("gate.example")).as_deref(), Some("gate.example"));
    }

    #[test]
    fn compression_pointers_are_refused() {
        let mut packet = vec![0u8; 12];
        packet.push(0xC0);
        packet.push(0x0C);
        assert!(parse_query_name(&packet).is_none());
    }

    #[test]
    fn rules_win_over_the_default_answer() {
        let gateway = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
        let pinned = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 9));
        let rules = RuleSet {
            dns: vec![
                DnsRule { host: "pinned.example".into(), answer: Some(pinned), nxdomain: false },
                DnsRule { host: "gone.example".into(), answer: None, nxdomain: true },
            ],
            http: Vec::new(),
        };
        assert_eq!(answer_for("pinned.example", &rules, gateway, true), DnsReply::Answer(pinned));
        assert_eq!(answer_for("gone.example", &rules, gateway, true), DnsReply::NxDomain);
        assert_eq!(answer_for("other.example", &rules, gateway, true), DnsReply::Answer(gateway));
        assert_eq!(answer_for("other.example", &rules, gateway, false), DnsReply::Forward);
    }
}

pub fn build_response(query: &[u8], reply: &DnsReply, ttl: u32) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let question_end = question_end(query)?;
    let mut out = Vec::with_capacity(question_end + 16);
    out.extend_from_slice(&query[0..2]);
    let rcode: u16 = match reply {
        DnsReply::NxDomain => 3,
        _ => 0,
    };
    let flags: u16 = 0x8180 | rcode;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let answers: u16 = match reply {
        DnsReply::Answer(_) => 1,
        _ => 0,
    };
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..question_end]);
    if let DnsReply::Answer(address) = reply {
        out.extend_from_slice(&[0xC0, 0x0C]);
        match address {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    Some(out)
}

fn question_end(query: &[u8]) -> Option<usize> {
    let mut offset = 12;
    loop {
        let len = *query.get(offset)? as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        offset += 1 + len;
    }
    let end = offset + 4;
    if end > query.len() {
        return None;
    }
    Some(end)
}

#[cfg(test)]
mod response_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn query(name: &str) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&[0, 1, 0, 1]);
        packet
    }

    #[test]
    fn an_answer_carries_the_address_and_keeps_the_id() {
        let q = query("gate.example");
        let gateway = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
        let out = build_response(&q, &DnsReply::Answer(gateway), 60).unwrap();
        assert_eq!(&out[0..2], &q[0..2]);
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
        assert_eq!(&out[out.len() - 4..], &[10, 66, 0, 1]);
        assert_eq!(out[3] & 0x0F, 0);
    }

    #[test]
    fn nxdomain_sets_the_code_and_carries_no_answer() {
        let q = query("gone.example");
        let out = build_response(&q, &DnsReply::NxDomain, 60).unwrap();
        assert_eq!(out[3] & 0x0F, 3);
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 0);
    }

    #[test]
    fn a_truncated_query_is_refused() {
        assert!(build_response(&[0u8; 8], &DnsReply::NxDomain, 60).is_none());
    }
}
