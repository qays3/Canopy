use anyhow::{Context, Result};
use std::path::Path;
use walkdir::WalkDir;

pub struct YaraSet {
    rules: yara_x::Rules,
}

#[derive(Debug, Clone)]
pub struct YaraHit {
    pub rule: String,
    pub tags: Vec<String>,
}

impl YaraSet {
    pub fn load(path: &Path) -> Result<(YaraSet, usize)> {
        let mut compiler = yara_x::Compiler::new();
        let mut loaded = 0usize;
        for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let file = entry.path();
            let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !ext.eq_ignore_ascii_case("yar") && !ext.eq_ignore_ascii_case("yara") {
                continue;
            }
            let source = std::fs::read_to_string(file)
                .with_context(|| format!("reading {}", file.display()))?;
            if compiler.add_source(source.as_str()).is_ok() {
                loaded += 1;
            }
        }
        let rules = compiler.build();
        Ok((YaraSet { rules }, loaded))
    }

    pub fn is_empty(&self) -> bool {
        self.rules.iter().count() == 0
    }

    pub fn count(&self) -> usize {
        self.rules.iter().count()
    }

    pub fn scan(&self, data: &[u8]) -> Vec<YaraHit> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let Ok(results) = scanner.scan(data) else {
            return Vec::new();
        };
        results
            .matching_rules()
            .map(|rule| YaraHit {
                rule: rule.identifier().to_string(),
                tags: rule.tags().map(|tag| tag.identifier().to_string()).collect(),
            })
            .collect()
    }
}
