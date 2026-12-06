use anyhow::{Context, Result};
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;

#[derive(Clone, Copy, Debug)]
pub enum Which {
    All,
    Sigma,
    Yara,
}

impl Which {
    pub fn parse(value: &str) -> Option<Which> {
        match value.to_ascii_lowercase().as_str() {
            "*" | "all" | "both" => Some(Which::All),
            "sigma" => Some(Which::Sigma),
            "yara" => Some(Which::Yara),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct SyncReport {
    pub sigma: usize,
    pub yara: usize,
}

const SIGMA_URL: &str = "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip";
const YARA_URL: &str =
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip";

pub fn sync(dir: &Path, which: Which) -> Result<SyncReport> {
    let mut report = SyncReport::default();
    if matches!(which, Which::All | Which::Sigma) {
        let bytes = download(SIGMA_URL)?;
        report.sigma = extract(&bytes, &dir.join("sigma"), &[".yml", ".yaml"], Some("/rules"))?;
    }
    if matches!(which, Which::All | Which::Yara) {
        let bytes = download(YARA_URL)?;
        report.yara = extract(&bytes, &dir.join("yara"), &[".yar", ".yara"], None)?;
    }
    Ok(report)
}

fn download(url: &str) -> Result<Vec<u8>> {
    let mut response =
        ureq::get(url).call().with_context(|| format!("downloading {url}"))?;
    let mut buffer = Vec::new();
    response
        .body_mut()
        .as_reader()
        .read_to_end(&mut buffer)
        .with_context(|| format!("reading response from {url}"))?;
    Ok(buffer)
}

fn extract(
    zip_bytes: &[u8],
    out: &Path,
    exts: &[&str],
    must_contain: Option<&str>,
) -> Result<usize> {
    fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut archive =
        zip::ZipArchive::new(Cursor::new(zip_bytes)).context("opening downloaded archive")?;
    let mut count = 0usize;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if !entry.is_file() {
            continue;
        }
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        if let Some(fragment) = must_contain {
            if !lower.contains(fragment) {
                continue;
            }
        }
        if !exts.iter().any(|ext| lower.ends_with(ext)) {
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        let target = out.join(flatten(&name));
        fs::write(&target, &data).with_context(|| format!("writing {}", target.display()))?;
        count += 1;
    }
    Ok(count)
}

fn flatten(name: &str) -> String {
    let trimmed = name.trim_end_matches('/');
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    let tail = if parts.len() > 3 { &parts[parts.len() - 3..] } else { &parts[..] };
    tail.join("_").replace([' ', ':'], "_")
}
