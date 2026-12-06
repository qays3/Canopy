use crate::event::{Event, EventKind};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Default, Serialize)]
pub struct StatsSnapshot {
    pub started_at: String,
    pub finished_at: String,
    pub connections: u64,
    pub bytes_in: u64,
    pub events_by_kind: BTreeMap<String, u64>,
    pub events_by_service: BTreeMap<String, u64>,
    pub top_hosts: Vec<(String, u64)>,
    pub artifacts: u64,
    pub packets: u64,
}

#[derive(Debug)]
pub struct Stats {
    started_at: String,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    connections: u64,
    bytes_in: u64,
    by_kind: BTreeMap<String, u64>,
    by_service: BTreeMap<String, u64>,
    hosts: BTreeMap<String, u64>,
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

impl Stats {
    pub fn new() -> Self {
        Self { started_at: now_rfc3339(), inner: Mutex::new(Inner::default()) }
    }

    pub fn record(&self, event: &Event) {
        let Ok(mut inner) = self.inner.lock() else { return };
        *inner.by_kind.entry(format!("{:?}", event.kind)).or_default() += 1;
        *inner.by_service.entry(event.service.clone()).or_default() += 1;
        if event.kind == EventKind::Connection {
            inner.connections += 1;
        }
        if let Some(bytes) = event.data.get("bytes_in").and_then(|v| v.as_u64()) {
            inner.bytes_in += bytes;
        }
        if let Some(host) = event.data.get("host").and_then(|v| v.as_str()) {
            if !host.is_empty() {
                *inner.hosts.entry(host.to_string()).or_default() += 1;
            }
        }
    }

    pub fn snapshot(&self, artifacts: u64, packets: u64) -> StatsSnapshot {
        let inner = self.inner.lock().expect("stats lock");
        let mut top: Vec<(String, u64)> =
            inner.hosts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        top.truncate(10);
        StatsSnapshot {
            started_at: self.started_at.clone(),
            finished_at: now_rfc3339(),
            connections: inner.connections,
            bytes_in: inner.bytes_in,
            events_by_kind: inner.by_kind.clone(),
            events_by_service: inner.by_service.clone(),
            top_hosts: top,
            artifacts,
            packets,
        }
    }
}

fn now_rfc3339() -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_counted_by_kind_and_service() {
        let stats = Stats::new();
        stats.record(&Event::new(EventKind::Connection, "http", "c"));
        stats.record(
            &Event::new(EventKind::HttpRequest, "http", "GET /")
                .with("bytes_in", 80u64)
                .with("host", "qayssarayra.com"),
        );
        let snap = stats.snapshot(0, 0);
        assert_eq!(snap.connections, 1);
        assert_eq!(snap.bytes_in, 80);
        assert_eq!(snap.by_service_count("http"), 2);
        assert_eq!(snap.top_hosts[0].0, "qayssarayra.com");
    }
}

impl StatsSnapshot {
    pub fn by_service_count(&self, service: &str) -> u64 {
        self.events_by_service.get(service).copied().unwrap_or(0)
    }
}
