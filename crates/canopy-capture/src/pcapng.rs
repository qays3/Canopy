use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

const BLOCK_SECTION_HEADER: u32 = 0x0A0D_0D0A;
const BLOCK_INTERFACE_DESCRIPTION: u32 = 0x0000_0001;
const BLOCK_ENHANCED_PACKET: u32 = 0x0000_0006;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("packet is larger than the snap length")]
    TooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    Raw,
}

impl LinkType {
    fn code(self) -> u16 {
        match self {
            Self::Ethernet => 1,
            Self::Raw => 101,
        }
    }
}

pub struct PcapngWriter<W: Write> {
    inner: W,
    snap_len: u32,
    packets: u64,
}

impl PcapngWriter<BufWriter<File>> {
    pub fn create(path: impl AsRef<Path>, link: LinkType) -> Result<Self, CaptureError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Self::new(BufWriter::new(File::create(path)?), link, 262_144)
    }
}

impl<W: Write> PcapngWriter<W> {
    pub fn new(inner: W, link: LinkType, snap_len: u32) -> Result<Self, CaptureError> {
        let mut writer = Self { inner, snap_len, packets: 0 };
        writer.write_section_header()?;
        writer.write_interface_description(link)?;
        Ok(writer)
    }

    pub fn packets(&self) -> u64 {
        self.packets
    }

    pub fn write_packet(&mut self, micros: u64, bytes: &[u8]) -> Result<(), CaptureError> {
        if bytes.len() as u32 > self.snap_len {
            return Err(CaptureError::TooLarge);
        }
        let padded = pad_to_four(bytes.len());
        let total = 32 + padded as u32;
        self.inner.write_all(&BLOCK_ENHANCED_PACKET.to_le_bytes())?;
        self.inner.write_all(&total.to_le_bytes())?;
        self.inner.write_all(&0u32.to_le_bytes())?;
        self.inner.write_all(&((micros >> 32) as u32).to_le_bytes())?;
        self.inner.write_all(&((micros & 0xFFFF_FFFF) as u32).to_le_bytes())?;
        self.inner.write_all(&(bytes.len() as u32).to_le_bytes())?;
        self.inner.write_all(&(bytes.len() as u32).to_le_bytes())?;
        self.inner.write_all(bytes)?;
        self.inner.write_all(&vec![0u8; padded - bytes.len()])?;
        self.inner.write_all(&total.to_le_bytes())?;
        self.packets += 1;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), CaptureError> {
        self.inner.flush()?;
        Ok(())
    }

    fn write_section_header(&mut self) -> Result<(), CaptureError> {
        let total: u32 = 28;
        self.inner.write_all(&BLOCK_SECTION_HEADER.to_le_bytes())?;
        self.inner.write_all(&total.to_le_bytes())?;
        self.inner.write_all(&BYTE_ORDER_MAGIC.to_le_bytes())?;
        self.inner.write_all(&1u16.to_le_bytes())?;
        self.inner.write_all(&0u16.to_le_bytes())?;
        self.inner.write_all(&(-1i64).to_le_bytes())?;
        self.inner.write_all(&total.to_le_bytes())?;
        Ok(())
    }

    fn write_interface_description(&mut self, link: LinkType) -> Result<(), CaptureError> {
        let total: u32 = 20;
        self.inner.write_all(&BLOCK_INTERFACE_DESCRIPTION.to_le_bytes())?;
        self.inner.write_all(&total.to_le_bytes())?;
        self.inner.write_all(&link.code().to_le_bytes())?;
        self.inner.write_all(&0u16.to_le_bytes())?;
        self.inner.write_all(&self.snap_len.to_le_bytes())?;
        self.inner.write_all(&total.to_le_bytes())?;
        Ok(())
    }
}

fn pad_to_four(len: usize) -> usize {
    len.div_ceil(4) * 4
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_one(packet: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = PcapngWriter::new(&mut out, LinkType::Ethernet, 65_535).unwrap();
            writer.write_packet(1_700_000_000_000_000, packet).unwrap();
            writer.flush().unwrap();
        }
        out
    }

    #[test]
    fn the_file_starts_with_the_section_header_magic() {
        let out = write_one(&[0xAA; 14]);
        assert_eq!(&out[0..4], &BLOCK_SECTION_HEADER.to_le_bytes());
        assert_eq!(&out[8..12], &BYTE_ORDER_MAGIC.to_le_bytes());
    }

    #[test]
    fn block_lengths_match_at_both_ends() {
        let out = write_one(&[0xBB; 13]);
        let start = 28 + 20;
        let total = u32::from_le_bytes(out[start + 4..start + 8].try_into().unwrap()) as usize;
        let tail =
            u32::from_le_bytes(out[start + total - 4..start + total].try_into().unwrap()) as usize;
        assert_eq!(total, tail);
        assert_eq!(total % 4, 0);
    }

    #[test]
    fn oversized_packets_are_refused() {
        let mut out = Vec::new();
        let mut writer = PcapngWriter::new(&mut out, LinkType::Raw, 8).unwrap();
        assert!(writer.write_packet(0, &[0u8; 9]).is_err());
    }
}
