use anyhow::Result;
use std::path::Path;
use walkdir::WalkDir;

pub struct SigmaRule {
    pub title: String,
    selections: Vec<Vec<Vec<String>>>,
}

pub struct SigmaSet {
    rules: Vec<SigmaRule>,
}

#[derive(Debug, Clone)]
pub struct SigmaHit {
    pub title: String,
}

impl SigmaSet {
    pub fn load(path: &Path) -> Result<(SigmaSet, usize)> {
        let mut rules = Vec::new();
        for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let file = entry.path();
            let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !ext.eq_ignore_ascii_case("yml") && !ext.eq_ignore_ascii_case("yaml") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(file) else {
                continue;
            };
            if let Some(rule) = parse(&text) {
                rules.push(rule);
            }
        }
        let count = rules.len();
        Ok((SigmaSet { rules }, count))
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn count(&self) -> usize {
        self.rules.len()
    }

    pub fn match_text(&self, haystack: &str) -> Vec<SigmaHit> {
        let hay = haystack.to_ascii_lowercase();
        let mut hits = Vec::new();
        for rule in &self.rules {
            if rule.matches(&hay) {
                hits.push(SigmaHit { title: rule.title.clone() });
            }
        }
        hits
    }
}

impl SigmaRule {
    fn matches(&self, hay: &str) -> bool {
        self.selections.iter().any(|selection| {
            !selection.is_empty()
                && selection
                    .iter()
                    .all(|values| values.iter().any(|value| hay.contains(value.as_str())))
        })
    }
}

fn parse(text: &str) -> Option<SigmaRule> {
    let doc: serde_yaml::Value = serde_yaml::from_str(text).ok()?;
    let title = doc.get("title").and_then(|v| v.as_str()).unwrap_or("sigma rule").to_string();
    let detection = doc.get("detection")?;
    let map = detection.as_mapping()?;
    let mut selections = Vec::new();
    for (key, value) in map {
        let Some(name) = key.as_str() else { continue };
        if name == "condition" || name == "timeframe" {
            continue;
        }
        let mut groups = Vec::new();
        collect(value, &mut groups);
        if !groups.is_empty() {
            selections.push(groups);
        }
    }
    if selections.is_empty() {
        return None;
    }
    Some(SigmaRule { title, selections })
}

fn collect(value: &serde_yaml::Value, groups: &mut Vec<Vec<String>>) {
    match value {
        serde_yaml::Value::Mapping(map) => {
            for (_, field_value) in map {
                let mut values = Vec::new();
                gather(field_value, &mut values);
                if !values.is_empty() {
                    groups.push(values);
                }
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                collect(item, groups);
            }
        }
        other => {
            let mut values = Vec::new();
            gather(other, &mut values);
            if !values.is_empty() {
                groups.push(values);
            }
        }
    }
}

fn gather(value: &serde_yaml::Value, out: &mut Vec<String>) {
    match value {
        serde_yaml::Value::String(text) => {
            let cleaned = text.trim().to_ascii_lowercase();
            if cleaned.len() >= 4 {
                out.push(cleaned);
            }
        }
        serde_yaml::Value::Number(number) => out.push(number.to_string()),
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                gather(item, out);
            }
        }
        _ => {}
    }
}
