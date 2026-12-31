//! Concrete CredentialSource implementations for OpenBao Transit GitHub App, OpenBao KV, OpenRouter, and Kaneo.
pub mod github;
#[cfg(feature = "kaneo")]
pub mod kaneo;
pub mod kv;
pub mod openrouter;

pub use github::OpenBaoTransitGithub;
#[cfg(feature = "kaneo")]
pub use kaneo::KaneoLeaseSource;
pub use kv::OpenBaoKvSource;
pub use openrouter::OpenRouterLeaseSource;
