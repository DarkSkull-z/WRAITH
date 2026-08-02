//! Configuration and CLI option types for `wraith-fuzz`.

use crate::types::FuzzMode;
use anyhow::{anyhow, Result};
use clap::Parser;
use std::path::PathBuf;
use std::time::Duration;

/// Async directory/parameter/vhost fuzzer for the WRAITH framework.
///
/// Streams progress to stderr as newline-delimited JSON objects and prints a
/// single JSON `FuzzReport` to stdout on completion.
#[derive(Debug, Clone, Parser)]
#[command(name = "wraith-fuzz", version, about, long_about = None)]
pub struct Cli {
    /// Target base URL, e.g. https://example.com/  (dir/param) or example.com (vhost).
    #[arg(short, long)]
    pub target: String,

    /// Fuzzing mode.
    #[arg(short, long, value_enum, default_value_t = ModeArg::Dir)]
    pub mode: ModeArg,

    /// Path to the wordlist (one candidate per line). Use "-" for stdin.
    #[arg(short, long)]
    pub wordlist: PathBuf,

    /// Concurrency level.
    #[arg(short, long, default_value_t = 40)]
    pub threads: usize,

    /// Per-request timeout (seconds).
    #[arg(long, default_value_t = 15)]
    pub timeout: u64,

    /// Max requests per second (0 = unlimited).
    #[arg(long, default_value_t = 0)]
    pub rate: u32,

    /// Follow redirects.
    #[arg(long, default_value_t = false)]
    pub follow_redirects: bool,

    /// Filter out responses with these HTTP status codes (comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub filter_status: Vec<u16>,

    /// Hide responses with these status codes (alias for filter-status).
    #[arg(long, value_delimiter = ',')]
    pub hide_status: Vec<u16>,

    /// Only show responses with these status codes.
    #[arg(long, value_delimiter = ',')]
    pub match_status: Vec<u16>,

    /// Hide responses whose body size (bytes) is in this set (comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub filter_size: Vec<usize>,

    /// HTTP method (GET / POST / PUT / HEAD / ...). For param mode this is
    /// applied to every request.
    #[arg(short = 'X', long, default_value = "GET")]
    pub method: String,

    /// HTTP header(s) to send. Repeatable. Format: "Key: value".
    #[arg(short = 'H', long, value_delimiter = '\n')]
    pub header: Vec<String>,

    /// Cookies to send (raw Cookie header value).
    #[arg(long)]
    pub cookie: Option<String>,

    /// User-Agent. Defaults to a recognizable WRAITH string.
    #[arg(long)]
    pub user_agent: Option<String>,

    /// For dir mode: append this extension to every word (e.g. ".php").
    #[arg(long)]
    pub extension: Option<String>,

    /// For dir mode: enable recursion into discovered directories up to N levels.
    #[arg(long, default_value_t = 0)]
    pub recursion: u32,

    /// For param mode: HTTP method (overrides -X for clarity).
    /// The injected parameter name is the wordlist entry; value comes from --param-value.
    #[arg(long, default_value = "sensitive")]
    pub param_value: String,

    /// For vhost mode: resolved IP of the server (Host header gets fuzzed).
    #[arg(long)]
    pub vhost_ip: Option<String>,

    /// Allow fuzzing RFC1918 / loopback targets.
    #[arg(long, default_value_t = false)]
    pub allow_private: bool,

    /// Suppress progress events on stderr.
    #[arg(long, default_value_t = false)]
    pub no_progress: bool,

    /// Verbose progress.
    #[arg(short, long, default_value_t = false)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum ModeArg {
    Dir,
    Param,
    Vhost,
}

impl ModeArg {
    pub fn to_mode(self) -> FuzzMode {
        match self {
            ModeArg::Dir => FuzzMode::Dir,
            ModeArg::Param => FuzzMode::Param,
            ModeArg::Vhost => FuzzMode::Vhost,
        }
    }
}

/// Validated runtime configuration derived from the CLI.
#[derive(Debug, Clone)]
pub struct Config {
    pub target: String,
    pub mode: FuzzMode,
    pub wordlist: PathBuf,
    pub threads: usize,
    pub timeout: Duration,
    pub rate: u32,
    pub follow_redirects: bool,
    pub filter_status: Vec<u16>,
    pub match_status: Vec<u16>,
    pub filter_size: Vec<usize>,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub user_agent: String,
    pub extension: Option<String>,
    pub recursion: u32,
    pub param_value: String,
    pub vhost_ip: Option<String>,
    pub allow_private: bool,
    pub no_progress: bool,
    pub verbose: bool,
}

impl Config {
    pub fn from_cli(cli: Cli) -> Result<Self> {
        if cli.threads == 0 {
            return Err(anyhow!("--threads must be > 0"));
        }
        let mut filter_status = cli.filter_status.clone();
        filter_status.extend(cli.hide_status.iter().copied());

        let mut headers: Vec<(String, String)> = Vec::new();
        for h in &cli.header {
            let (k, v) = h
                .split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .ok_or_else(|| anyhow!("invalid header (expected 'Key: value'): {h}"))?;
            headers.push((k, v));
        }
        if let Some(c) = &cli.cookie {
            headers.push(("Cookie".to_string(), c.clone()));
        }

        let user_agent = cli
            .user_agent
            .clone()
            .unwrap_or_else(|| format!("wraith-fuzz/{}", env!("CARGO_PKG_VERSION")));

        Ok(Config {
            target: cli.target.trim().trim_end_matches('/').to_string(),
            mode: cli.mode.to_mode(),
            wordlist: cli.wordlist,
            threads: cli.threads,
            timeout: Duration::from_secs(cli.timeout),
            rate: cli.rate,
            follow_redirects: cli.follow_redirects,
            filter_status,
            match_status: cli.match_status,
            filter_size: cli.filter_size,
            method: cli.method.to_uppercase(),
            headers,
            user_agent,
            extension: cli.extension,
            recursion: cli.recursion,
            param_value: cli.param_value,
            vhost_ip: cli.vhost_ip,
            allow_private: cli.allow_private,
            no_progress: cli.no_progress,
            verbose: cli.verbose,
        })
    }
}
