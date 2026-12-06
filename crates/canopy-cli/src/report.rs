use crate::manual;
use anyhow::Context;
use canopy_core::{Config, Service};
use canopy_tls::Authority;
use std::path::Path;
use std::process::ExitCode;

pub fn list_services() {
    println!("{:<10}{:<8}{:<6}tls", "service", "port", "proto");
    for service in Service::all() {
        println!(
            "{:<10}{:<8}{:<6}{}",
            service.name(),
            if service.port() == 0 { "any".to_string() } else { service.port().to_string() },
            if service.is_udp() { "udp" } else { "tcp" },
            if service.needs_tls() { "yes" } else { "no" }
        );
    }
}

pub fn check_rules(path: &Path) -> anyhow::Result<ExitCode> {
    let config = Config::load(path).with_context(|| format!("reading {}", path.display()))?;
    println!("{} dns rules, {} http rules", config.rules.dns.len(), config.rules.http.len());
    for rule in &config.rules.dns {
        let action = if rule.nxdomain {
            "nxdomain".to_string()
        } else {
            rule.answer.map(|a| a.to_string()).unwrap_or_else(|| "gateway".into())
        };
        println!("dns   {:<28}{}", rule.host, action);
    }
    for rule in &config.rules.http {
        println!("http  {:<28}{} {}", rule.path, rule.status, rule.content_type);
    }
    Ok(ExitCode::SUCCESS)
}

pub fn export_ca(path: &Path) -> anyhow::Result<ExitCode> {
    let authority = Authority::generate("Canopy Root")?;
    authority.write_root(path)?;
    println!("{}", path.display());
    Ok(ExitCode::SUCCESS)
}

pub fn sync_rules(dir: &Path, which: &str) -> anyhow::Result<ExitCode> {
    let Some(which) = canopy_rules::Which::parse(which) else {
        eprintln!("canopy: --sync-rules takes all, sigma, or yara");
        return Ok(ExitCode::from(2));
    };
    println!("downloading rules into {}", dir.display());
    let report = canopy_rules::sync(dir, which)?;
    println!(
        "done: {} sigma rules in {}/sigma, {} yara rules in {}/yara",
        report.sigma,
        dir.display(),
        report.yara,
        dir.display()
    );
    Ok(ExitCode::SUCCESS)
}

pub fn man(topic: &str) -> anyhow::Result<ExitCode> {
    if topic == "overview" {
        println!("{}", manual::overview());
        return Ok(ExitCode::SUCCESS);
    }
    if topic == "list" {
        print!("{}", manual::list());
        return Ok(ExitCode::SUCCESS);
    }
    match manual::page(topic) {
        Some(page) => {
            print!("{page}");
            Ok(ExitCode::SUCCESS)
        }
        None => {
            eprintln!("unknown topic: {topic}");
            print!("{}", manual::list());
            Ok(ExitCode::from(2))
        }
    }
}

pub fn explain(code: &str) -> anyhow::Result<ExitCode> {
    let text = match code {
        "0" => "success",
        "1" => "generic error",
        "2" => "usage error, including two action flags in one invocation",
        _ => {
            eprintln!("unknown exit code: {code}");
            return Ok(ExitCode::from(2));
        }
    };
    println!("{code}: {text}");
    Ok(ExitCode::SUCCESS)
}
