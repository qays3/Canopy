mod config;
mod dump;
mod event;
mod rules;
mod service;
mod stats;

pub use config::{Config, ConfigError, Mode};
pub use dump::{Dump, Dumped};
pub use event::{Direction, Event, EventKind, EventSink, FnSink, NullSink};
pub use rules::{DnsRule, HttpRule, RuleSet};
pub use service::{Service, ServiceSet};
pub use stats::{Stats, StatsSnapshot};

pub fn run_id() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}
