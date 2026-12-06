use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsRule {
    pub host: String,
    #[serde(default)]
    pub answer: Option<IpAddr>,
    #[serde(default)]
    pub nxdomain: bool,
    #[serde(default)]
    pub cname: Option<String>,
    #[serde(default)]
    pub mx: Option<String>,
    #[serde(default)]
    pub txt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRule {
    pub path: String,
    #[serde(default = "default_status")]
    pub status: u16,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub body_file: Option<String>,
}

fn default_status() -> u16 {
    200
}

fn default_content_type() -> String {
    "text/html; charset=utf-8".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSet {
    pub dns: Vec<DnsRule>,
    pub http: Vec<HttpRule>,
}

impl RuleSet {
    pub fn dns_for(&self, host: &str) -> Option<&DnsRule> {
        self.dns.iter().find(|rule| matches_host(&rule.host, host))
    }

    pub fn http_for(&self, path: &str) -> Option<&HttpRule> {
        self.http
            .iter()
            .filter(|rule| path.starts_with(&rule.path))
            .max_by_key(|rule| rule.path.len())
    }
}

fn matches_host(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    pattern.eq_ignore_ascii_case(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> RuleSet {
        RuleSet {
            dns: vec![
                DnsRule { host: "*.example".into(), ..Default::default() },
                DnsRule { host: "blocked.test".into(), nxdomain: true, ..Default::default() },
            ],
            http: vec![
                HttpRule {
                    path: "/".into(),
                    status: 200,
                    content_type: "text/html".into(),
                    body: "root".into(),
                    body_file: None,
                },
                HttpRule {
                    path: "/gate.php".into(),
                    status: 200,
                    content_type: "text/plain".into(),
                    body: "ok".into(),
                    body_file: None,
                },
            ],
        }
    }

    #[test]
    fn wildcards_match_subdomains() {
        assert!(rules().dns_for("gate.example").is_some());
        assert!(rules().dns_for("other.test").is_none());
    }

    #[test]
    fn the_longest_path_rule_wins() {
        let set = rules();
        assert_eq!(set.http_for("/gate.php").unwrap().body, "ok");
        assert_eq!(set.http_for("/anything").unwrap().body, "root");
    }

    #[test]
    fn nxdomain_rules_are_kept() {
        assert!(rules().dns_for("blocked.test").unwrap().nxdomain);
    }
}
