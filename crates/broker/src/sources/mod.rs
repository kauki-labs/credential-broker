//! Concrete CredentialSource implementations for OpenBao Transit GitHub App, OpenBao KV, and OpenRouter.
pub mod github;
pub mod kv;
pub mod openrouter;

pub use github::OpenBaoTransitGithub;
pub use kv::OpenBaoKvSource;
pub use openrouter::OpenRouterLeaseSource;
