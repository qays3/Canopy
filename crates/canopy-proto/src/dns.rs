use std::net::IpAddr;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsReply {
    Ip(IpAddr),
    Cname(String),
    Mx(String),
    Txt(String),
    NxDomain,
    NoData,
    Forward,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
}

pub fn parse_query_name(packet: &[u8]) -> Option<String> {
    parse_question(packet).map(|q| q.name)
}

pub fn parse_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 13 {
        return None;
    }
    let mut labels = Vec::new();
    let mut offset = 12;
    loop {
        let len = *packet.get(offset)? as usize;
        if len == 0 {
            offset += 1;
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
    let qtype = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
    Some(DnsQuestion { name: labels.join("."), qtype })
}

pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        QTYPE_A => "A",
        QTYPE_AAAA => "AAAA",
        QTYPE_CNAME => "CNAME",
        QTYPE_MX => "MX",
        QTYPE_TXT => "TXT",
        _ => "OTHER",
    }
}

pub fn answer_for(
    host: &str,
    qtype: u16,
    rules: &canopy_core::RuleSet,
    default: IpAddr,
    local: bool,
) -> DnsReply {
    if let Some(rule) = rules.dns_for(host) {
        if rule.nxdomain {
            return DnsReply::NxDomain;
        }
        match qtype {
            QTYPE_MX => {
                if let Some(mx) = rule.mx.as_ref() {
                    return DnsReply::Mx(mx.clone());
                }
            }
            QTYPE_TXT => {
                if let Some(txt) = rule.txt.as_ref() {
                    return DnsReply::Txt(txt.clone());
                }
            }
            QTYPE_CNAME => {
                if let Some(cname) = rule.cname.as_ref() {
                    return DnsReply::Cname(cname.clone());
                }
            }
            _ => {}
        }
        if let Some(cname) = rule.cname.as_ref() {
            if qtype == QTYPE_A || qtype == QTYPE_AAAA {
                return DnsReply::Cname(cname.clone());
            }
        }
        if let Some(answer) = rule.answer {
            if qtype == QTYPE_A || qtype == QTYPE_AAAA {
                return DnsReply::Ip(answer);
            }
        }
    }
    if !local {
        return DnsReply::Forward;
    }
    match qtype {
        QTYPE_A | QTYPE_AAAA => DnsReply::Ip(default),
        _ => DnsReply::NoData,
    }
}

pub fn build_response(query: &[u8], reply: &DnsReply, ttl: u32) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let question_end = question_end(query)?;
    let mut out = Vec::with_capacity(question_end + 32);
    out.extend_from_slice(&query[0..2]);
    let rcode: u16 = match reply {
        DnsReply::NxDomain => 3,
        _ => 0,
    };
    let flags: u16 = 0x8180 | rcode;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let answers: u16 = match reply {
        DnsReply::NxDomain | DnsReply::NoData | DnsReply::Forward => 0,
        _ => 1,
    };
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..question_end]);

    match reply {
        DnsReply::Ip(IpAddr::V4(v4)) => {
            push_name_pointer(&mut out);
            push_rr_head(&mut out, QTYPE_A, ttl, 4);
            out.extend_from_slice(&v4.octets());
        }
        DnsReply::Ip(IpAddr::V6(v6)) => {
            push_name_pointer(&mut out);
            push_rr_head(&mut out, QTYPE_AAAA, ttl, 16);
            out.extend_from_slice(&v6.octets());
        }
        DnsReply::Cname(target) => {
            let encoded = encode_name(target);
            push_name_pointer(&mut out);
            push_rr_head(&mut out, QTYPE_CNAME, ttl, encoded.len() as u16);
            out.extend_from_slice(&encoded);
        }
        DnsReply::Mx(host) => {
            let encoded = encode_name(host);
            push_name_pointer(&mut out);
            push_rr_head(&mut out, QTYPE_MX, ttl, (encoded.len() + 2) as u16);
            out.extend_from_slice(&10u16.to_be_bytes());
            out.extend_from_slice(&encoded);
        }
        DnsReply::Txt(text) => {
            let bytes = text.as_bytes();
            let chunk = &bytes[..bytes.len().min(255)];
            push_name_pointer(&mut out);
            push_rr_head(&mut out, QTYPE_TXT, ttl, (chunk.len() + 1) as u16);
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
        DnsReply::NxDomain | DnsReply::NoData | DnsReply::Forward => {}
    }
    Some(out)
}

fn push_name_pointer(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0xC0, 0x0C]);
}

fn push_rr_head(out: &mut Vec<u8>, rtype: u16, ttl: u32, rdlen: u16) {
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&rdlen.to_be_bytes());
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
    out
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
mod tests {
    use super::*;
    use canopy_core::{DnsRule, RuleSet};
    use std::net::Ipv4Addr;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet
    }

    #[test]
    fn a_query_name_and_type_are_read_back() {
        let q = parse_question(&query("gate.example", QTYPE_MX)).unwrap();
        assert_eq!(q.name, "gate.example");
        assert_eq!(q.qtype, QTYPE_MX);
    }

    #[test]
    fn compression_pointers_are_refused() {
        let mut packet = vec![0u8; 12];
        packet.push(0xC0);
        packet.push(0x0C);
        assert!(parse_question(&packet).is_none());
    }

    #[test]
    fn rules_win_over_the_default_answer() {
        let gateway = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
        let pinned = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 9));
        let rules = RuleSet {
            dns: vec![
                DnsRule { host: "pinned.example".into(), answer: Some(pinned), ..Default::default() },
                DnsRule { host: "gone.example".into(), nxdomain: true, ..Default::default() },
            ],
            http: Vec::new(),
        };
        assert_eq!(
            answer_for("pinned.example", QTYPE_A, &rules, gateway, true),
            DnsReply::Ip(pinned)
        );
        assert_eq!(answer_for("gone.example", QTYPE_A, &rules, gateway, true), DnsReply::NxDomain);
        assert_eq!(answer_for("other.example", QTYPE_A, &rules, gateway, true), DnsReply::Ip(gateway));
        assert_eq!(answer_for("other.example", QTYPE_A, &rules, gateway, false), DnsReply::Forward);
    }

    #[test]
    fn mx_txt_and_cname_rules_are_answered() {
        let gateway = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
        let rules = RuleSet {
            dns: vec![DnsRule {
                host: "c2.example".into(),
                mx: Some("mail.c2.example".into()),
                txt: Some("v=spf1 -all".into()),
                cname: Some("real.c2.example".into()),
                ..Default::default()
            }],
            http: Vec::new(),
        };
        assert_eq!(
            answer_for("c2.example", QTYPE_MX, &rules, gateway, true),
            DnsReply::Mx("mail.c2.example".into())
        );
        assert_eq!(
            answer_for("c2.example", QTYPE_TXT, &rules, gateway, true),
            DnsReply::Txt("v=spf1 -all".into())
        );
        assert_eq!(
            answer_for("c2.example", QTYPE_CNAME, &rules, gateway, true),
            DnsReply::Cname("real.c2.example".into())
        );
    }

    #[test]
    fn unknown_types_with_no_rule_are_nodata_not_error() {
        let gateway = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
        let rules = RuleSet::default();
        assert_eq!(answer_for("x.example", QTYPE_TXT, &rules, gateway, true), DnsReply::NoData);
    }

    #[test]
    fn an_a_answer_carries_the_address_and_keeps_the_id() {
        let q = query("gate.example", QTYPE_A);
        let gateway = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
        let out = build_response(&q, &DnsReply::Ip(gateway), 60).unwrap();
        assert_eq!(&out[0..2], &q[0..2]);
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
        assert_eq!(&out[out.len() - 4..], &[10, 66, 0, 1]);
        assert_eq!(out[3] & 0x0F, 0);
    }

    #[test]
    fn a_txt_answer_is_length_prefixed() {
        let q = query("c2.example", QTYPE_TXT);
        let out = build_response(&q, &DnsReply::Txt("hello".into()), 60).unwrap();
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
        assert_eq!(out[out.len() - 6], 5);
        assert_eq!(&out[out.len() - 5..], b"hello");
    }

    #[test]
    fn nxdomain_sets_the_code_and_carries_no_answer() {
        let q = query("gone.example", QTYPE_A);
        let out = build_response(&q, &DnsReply::NxDomain, 60).unwrap();
        assert_eq!(out[3] & 0x0F, 3);
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 0);
    }

    #[test]
    fn a_truncated_query_is_refused() {
        assert!(build_response(&[0u8; 8], &DnsReply::NxDomain, 60).is_none());
    }
}
