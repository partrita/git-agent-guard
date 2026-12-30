//! git-agent-guard: block AI-agent leftovers before they reach git history.
//!
//! Pure Rust rewrite (v0.2.0) of the v0.1.0 Python CLI; behaviour, messages and
//! report bytes match the Python baseline.

pub const TOOL_NAME: &str = "git-agent-guard";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod cli;
pub mod gitio;
pub mod helptext;
pub mod hook;
pub mod json;
pub mod pytext;
pub mod render;
pub mod rules;
pub mod scanning;
