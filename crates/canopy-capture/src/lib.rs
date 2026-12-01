mod frame;
mod pcapng;

pub use frame::{loopback_pair, synth_packet, Transport};
pub use pcapng::{CaptureError, LinkType, PcapngWriter};

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Mutex;

pub struct Capture {
    writer: Mutex<PcapngWriter<std::io::BufWriter<std::fs::File>>>,
    start: std::time::Instant,
}

impl Capture {
    pub fn create(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        Ok(Self {
            writer: Mutex::new(PcapngWriter::create(path, LinkType::Raw)?),
            start: std::time::Instant::now(),
        })
    }

    pub fn record(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        transport: Transport,
        payload: &[u8],
    ) {
        let Some(packet) = synth_packet(source, destination, transport, payload) else { return };
        let micros = self.start.elapsed().as_micros() as u64;
        if let Ok(mut writer) = self.writer.lock() {
            let _ = writer.write_packet(micros, &packet);
            let _ = writer.flush();
        }
    }

    pub fn packets(&self) -> u64 {
        self.writer.lock().map(|writer| writer.packets()).unwrap_or(0)
    }
}
