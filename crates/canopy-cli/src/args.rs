use clap::{ArgGroup, Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum ModeArg {
    Isolated,
    Controlled,
    Passthrough,
}

#[derive(Debug, Parser)]
#[command(
    name = "canopy",
    about = "A fake internet for malware analysis labs. Answers every service the sample reaches for.",
    version
)]
#[command(group(
    ArgGroup::new("action").multiple(false).args(["list_services", "rules_check", "export_ca", "man", "examples", "explain", "sync_rules"])
))]
pub struct Args {
    #[arg(short = 's', long, value_name = "LIST", value_delimiter = ',')]
    pub services: Vec<String>,

    #[arg(short = 'm', long, value_enum, value_name = "MODE", default_value = "isolated")]
    pub mode: ModeArg,

    #[arg(short = 'b', long, value_name = "ADDRESS", default_value = "0.0.0.0")]
    pub bind: String,

    #[arg(long, value_name = "ADDRESS", default_value = "10.66.0.1")]
    pub answer_with: String,

    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    pub allow: Vec<String>,

    #[arg(short = 'r', long, value_name = "PATH")]
    pub rules: Option<PathBuf>,

    #[arg(long, value_name = "SELECTOR")]
    pub scan: Option<String>,

    #[arg(long, value_name = "DIR", default_value = "./rules")]
    pub rules_dir: PathBuf,

    #[arg(long, value_name = "WHICH")]
    pub sync_rules: Option<String>,

    #[arg(short = 'c', long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[arg(long, value_name = "PATH")]
    pub capture: Option<PathBuf>,

    #[arg(long)]
    pub no_capture: bool,

    #[arg(long, value_name = "DIR")]
    pub dump: Option<PathBuf>,

    #[arg(long, value_name = "PATH")]
    pub summary: Option<PathBuf>,

    #[arg(long, value_name = "PORT", value_delimiter = ',')]
    pub extra_port: Vec<u16>,

    #[arg(long, overrides_with = "no_tls_intercept")]
    pub tls_intercept: bool,

    #[arg(long)]
    pub no_tls_intercept: bool,

    #[arg(long, value_name = "PATH")]
    pub export_ca: Option<PathBuf>,

    #[arg(long)]
    pub i_understand_the_risk: bool,

    #[arg(long)]
    pub kill_conflicts: bool,

    #[arg(long)]
    pub list_services: bool,

    #[arg(long, value_name = "PATH")]
    pub rules_check: Option<PathBuf>,

    #[arg(long, value_name = "TOPIC", num_args = 0..=1, default_missing_value = "overview")]
    pub man: Option<String>,

    #[arg(long)]
    pub examples: bool,

    #[arg(long, value_name = "CODE")]
    pub explain: Option<String>,

    #[arg(long, value_name = "DIR")]
    pub log_dir: Option<PathBuf>,

    #[arg(long)]
    pub hexdump: bool,

    #[arg(long, value_name = "SECS", default_value = "0")]
    pub stats_interval: u64,

    #[arg(long)]
    pub no_banner: bool,

    #[arg(long)]
    pub no_color: bool,

    #[arg(long)]
    pub json: bool,

    #[arg(short = 'q', long)]
    pub quiet: bool,
}
