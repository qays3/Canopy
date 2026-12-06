use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Serialize)]
pub struct Dumped {
    pub service: String,
    pub kind: String,
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
}

pub struct Dump {
    dir: PathBuf,
    counter: AtomicU64,
}

impl Dump {
    pub fn new(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir, counter: AtomicU64::new(0) })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn save(&self, service: &str, kind: &str, data: &[u8]) -> std::io::Result<Dumped> {
        let sha = hex::encode(Sha256::digest(data));
        let seq = self.counter.fetch_add(1, Ordering::SeqCst);
        let name = format!("{service}-{kind}-{seq:04}-{}.bin", &sha[..16]);
        let path = self.dir.join(&name);
        std::fs::write(&path, data)?;
        Ok(Dumped {
            service: service.to_string(),
            kind: kind.to_string(),
            path: path.to_string_lossy().to_string(),
            bytes: data.len(),
            sha256: sha,
        })
    }

    pub fn count(&self) -> u64 {
        self.counter.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_blob_is_hashed_and_written() {
        let dir = std::env::temp_dir().join(format!("canopy-dump-{}", std::process::id()));
        let dump = Dump::new(&dir).unwrap();
        let out = dump.save("http", "post", b"id=1&stage=hello").unwrap();
        assert_eq!(out.bytes, 16);
        assert_eq!(out.sha256.len(), 64);
        assert!(std::path::Path::new(&out.path).exists());
        assert_eq!(std::fs::read(&out.path).unwrap(), b"id=1&stage=hello");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn names_do_not_collide_across_saves() {
        let dir = std::env::temp_dir().join(format!("canopy-dump2-{}", std::process::id()));
        let dump = Dump::new(&dir).unwrap();
        let a = dump.save("ftp", "stor", b"same").unwrap();
        let b = dump.save("ftp", "stor", b"same").unwrap();
        assert_ne!(a.path, b.path);
        std::fs::remove_dir_all(&dir).ok();
    }
}
