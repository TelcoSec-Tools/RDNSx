//! RDNSx CLI - Fast and multi-purpose DNS toolkit

#![forbid(unsafe_code)]

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

mod cli;
mod commands;
mod exporters;
mod output_writer;

use cli::Cli;

pub const BANNER: &str = r#"
██████╗ ██████╗ ███╗   ██╗███████╗██╗  ██╗
██╔══██╗██╔══██╗████╗  ██║██╔════╝╚██╗██╔╝
██████╔╝██║  ██║██╔██╗ ██║███████╗ ╚███╔╝
██╔══██╗██║  ██║██║╚██╗██║╚════██║ ██╔██╗
██║  ██║██████╔╝██║ ╚████║███████║██╔╝ ██╗
╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝

              TelcoSec RDNSx
    Fast and multi-purpose DNS toolkit
"#;

pub fn print_banner() {
    eprint!("{}", BANNER);
}

#[tokio::main]
async fn main() -> Result<()> {
    // Parse CLI arguments first to check for silent mode
    let cli = Cli::parse();

    // Print banner to stderr unless silent mode is enabled, keeping stdout clean for piping/JSON
    if !cli.silent {
        print_banner();
        eprintln!();
    }

    // Initialize tracing on stderr so diagnostic logs never pollute stdout results
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    cli.run().await
}
