//! Unified Git, Radicle & Forge Engine (`veco`).

pub mod acl;
pub mod auth;
pub mod cli;
pub mod config;
pub mod error;
pub mod events;
pub mod git;
pub mod hooks;
pub mod http;
pub mod path;
pub mod radicle;
pub mod ssh;
pub mod store;

/// Returns this crate's display name.
pub fn name() -> &'static str {
    "veco"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_name() {
        assert_eq!(name(), "veco");
    }
}
