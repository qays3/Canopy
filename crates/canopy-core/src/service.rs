use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    Dns,
    Http,
    Https,
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Tftp,
    Irc,
    Catchall,
}

impl Service {
    pub fn defaults() -> Vec<Service> {
        vec![
            Service::Dns,
            Service::Http,
            Service::Https,
            Service::Smtp,
            Service::Ftp,
            Service::Catchall,
        ]
    }

    pub fn all() -> &'static [Service] {
        &[
            Service::Dns,
            Service::Http,
            Service::Https,
            Service::Smtp,
            Service::Imap,
            Service::Pop3,
            Service::Ftp,
            Service::Tftp,
            Service::Irc,
            Service::Catchall,
        ]
    }

    pub fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "dns" => Self::Dns,
            "http" => Self::Http,
            "https" => Self::Https,
            "smtp" => Self::Smtp,
            "imap" => Self::Imap,
            "pop3" => Self::Pop3,
            "ftp" => Self::Ftp,
            "tftp" => Self::Tftp,
            "irc" => Self::Irc,
            "catchall" => Self::Catchall,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Http => "http",
            Self::Https => "https",
            Self::Smtp => "smtp",
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Ftp => "ftp",
            Self::Tftp => "tftp",
            Self::Irc => "irc",
            Self::Catchall => "catchall",
        }
    }

    pub fn port(self) -> u16 {
        match self {
            Self::Dns => 53,
            Self::Http => 80,
            Self::Https => 443,
            Self::Smtp => 25,
            Self::Imap => 143,
            Self::Pop3 => 110,
            Self::Ftp => 21,
            Self::Tftp => 69,
            Self::Irc => 6667,
            Self::Catchall => 0,
        }
    }

    pub fn is_udp(self) -> bool {
        matches!(self, Self::Dns | Self::Tftp)
    }

    pub fn needs_tls(self) -> bool {
        matches!(self, Self::Https)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ServiceSet(Vec<Service>);

impl ServiceSet {
    pub fn new(services: impl IntoIterator<Item = Service>) -> Self {
        let mut list: Vec<Service> = services.into_iter().collect();
        list.sort_by_key(|service| service.port());
        list.dedup();
        Self(list)
    }

    pub fn parse_list(names: &[String]) -> Result<Self, String> {
        let mut out = Vec::new();
        for name in names {
            out.push(Service::parse(name).ok_or_else(|| name.clone())?);
        }
        Ok(Self::new(out))
    }

    pub fn contains(&self, service: Service) -> bool {
        self.0.contains(&service)
    }

    pub fn iter(&self) -> impl Iterator<Item = Service> + '_ {
        self.0.iter().copied()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for service in Service::all() {
            assert_eq!(Service::parse(service.name()), Some(*service));
        }
    }

    #[test]
    fn unknown_names_are_reported() {
        let names = vec!["dns".to_string(), "gopher".to_string()];
        assert_eq!(ServiceSet::parse_list(&names).unwrap_err(), "gopher");
    }

    #[test]
    fn dns_and_tftp_are_the_udp_pair() {
        assert!(Service::Dns.is_udp());
        assert!(Service::Tftp.is_udp());
        assert!(!Service::Http.is_udp());
    }
}
