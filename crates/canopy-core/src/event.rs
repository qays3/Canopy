use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    Out,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Listening,
    Connection,
    DnsQuery,
    HttpRequest,
    MailMessage,
    FileTransfer,
    IrcLine,
    RawPayload,
    TlsHandshake,
    Detection,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub ts: String,
    pub kind: EventKind,
    pub service: String,
    pub direction: Direction,
    pub peer: Option<SocketAddr>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data: BTreeMap<String, serde_json::Value>,
    #[serde(skip)]
    pub payload: Option<Vec<u8>>,
}

impl Event {
    pub fn new(kind: EventKind, service: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            ts: now_rfc3339(),
            kind,
            service: service.into(),
            direction: Direction::In,
            peer: None,
            summary: summary.into(),
            data: BTreeMap::new(),
            payload: None,
        }
    }

    pub fn payload(mut self, bytes: &[u8]) -> Self {
        self.payload = Some(bytes.to_vec());
        self
    }

    pub fn peer(mut self, peer: SocketAddr) -> Self {
        self.peer = Some(peer);
        self
    }

    pub fn direction(mut self, direction: Direction) -> Self {
        self.direction = direction;
        self
    }

    pub fn with(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        self.data.insert(key.to_string(), value.into());
        self
    }
}

pub trait EventSink: Send + Sync {
    fn emit(&self, event: Event);
}

pub struct NullSink;

impl EventSink for NullSink {
    fn emit(&self, _event: Event) {}
}

pub struct FnSink<F>(pub F);

impl<F> EventSink for FnSink<F>
where
    F: Fn(Event) + Send + Sync,
{
    fn emit(&self, event: Event) {
        (self.0)(event)
    }
}

fn now_rfc3339() -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn a_sink_receives_what_the_gateway_emits() {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let sink = FnSink(move |_event: Event| {
            seen.fetch_add(1, Ordering::SeqCst);
        });
        sink.emit(Event::new(EventKind::DnsQuery, "dns", "gate.example"));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
}
