//! Entry point for the `wraith-fuzz` binary.

use clap::Parser;
use std::process::ExitCode;
use wraith_fuzz::{run, Cli};

#[tokio::main]
async fn main() -> ExitCode {
    // Initialize tracing so internal debug output is available via RUST_LOG.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .compact()
        .try_init()
        .ok();

    let cli = Cli::parse();
    let cfg = match wraith_fuzz::Config::from_cli(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            return ExitCode::from(2);
        }
    };

    match run(cfg).await {
        Ok(report) => {
            match serde_json::to_string_pretty(&report) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error serializing report: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
