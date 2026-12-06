use crate::rules::RuleSet;
use crate::service::Service;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read the configuration: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot parse the configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("passthrough mode needs the explicit acknowledgement")]
    PassthroughNotAcknowledged,
    #[error("unknown service: {0}")]
    UnknownService(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Isolated,
    Controlled,
    Passthrough,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub mode: Mode,
    pub bind: IpAddr,
    pub services: Vec<Service>,
    pub allow: Vec<String>,
    pub tls_intercept: bool,
    pub capture: Option<PathBuf>,
    pub answer_with: IpAddr,
    pub rules: RuleSet,
    pub passthrough_acknowledged: bool,
    pub dump: Option<PathBuf>,
    pub summary: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::Isolated,
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            services: Service::defaults(),
            allow: Vec::new(),
            tls_intercept: true,
            capture: None,
            answer_with: IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)),
            rules: RuleSet::default(),
            passthrough_acknowledged: false,
            dump: None,
            summary: None,
        }
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&raw)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.mode == Mode::Passthrough && !self.passthrough_acknowledged {
            return Err(ConfigError::PassthroughNotAcknowledged);
        }
        Ok(())
    }

    pub fn answers_locally(&self, host: &str) -> bool {
        match self.mode {
            Mode::Isolated => true,
            Mode::Passthrough => false,
            Mode::Controlled => !self.allow.iter().any(|allowed| allowed == host),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_answers_everything() {
        let config = Config::default();
        assert!(config.answers_locally("gate.example"));
    }

    #[test]
    fn controlled_lets_the_allow_list_out() {
        let config = Config {
            mode: Mode::Controlled,
            allow: vec!["update.example".into()],
            ..Default::default()
        };
        assert!(!config.answers_locally("update.example"));
        assert!(config.answers_locally("gate.example"));
    }

    #[test]
    fn passthrough_without_acknowledgement_is_refused() {
        let config = Config { mode: Mode::Passthrough, ..Default::default() };
        assert!(config.validate().is_err());
    }
}
