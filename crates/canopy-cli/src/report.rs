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
