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
