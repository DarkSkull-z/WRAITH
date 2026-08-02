//! wraith-fuzz — async directory/parameter/vhost fuzzer.
//!
//! This crate is both a library (for embedding into other Rust tools) and a
//! binary (`wraith-fuzz`) that emits a JSON `FuzzReport` to stdout.

pub mod analyze;
pub mod config;
pub mod engine;
pub mod types;

pub use config::{Cli, Config};
pub use engine::run;
pub use types::{FuzzHit, FuzzMode, FuzzReport, FuzzStats};
