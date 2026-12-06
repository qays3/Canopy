mod args;
mod gateway;
mod manual;
mod preflight;
mod report;
mod term;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = args::Args::parse();
    term::enable_ansi();
    term::set_color(term::decide_color(args.no_color, args.json));
    init_tracing(args.quiet, args.json);
    match run(args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("canopy: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: args::Args) -> anyhow::Result<ExitCode> {
    if args.list_services {
        report::list_services();
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(path) = args.rules_check.clone() {
        return report::check_rules(&path);
    }
    if let Some(path) = args.export_ca.clone() {
        return report::export_ca(&path);
    }
    if let Some(topic) = args.man.clone() {
        return report::man(&topic);
    }
    if args.examples {
        println!("{}", manual::examples());
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(code) = args.explain.clone() {
        return report::explain(&code);
    }
    if let Some(which) = args.sync_rules.clone() {
        return report::sync_rules(&args.rules_dir, &which);
    }
    gateway::start(args)
}

fn init_tracing(quiet: bool, json: bool) {
    if json {
        return;
    }
    let level = if quiet { "error" } else { "warn" };
    let filter = std::env::var("CANOPY_LOG").unwrap_or_else(|_| level.to_string());
    let _ = tracing_subscriber::fmt().with_env_filter(filter).with_target(false).try_init();
}
