//! Concrete CredentialSource implementations for OpenBao Transit GitHub App, OpenBao KV, OpenRouter, and Kaneo.
pub mod github;
#[cfg(feature = "kaneo")]
pub mod kaneo;
pub mod kv;
pub mod kv_pool;
pub mod openbao_jwt;
pub mod openrouter;
pub mod pass_through;

pub use github::{OpenBaoTransitGithub, RevokeProbeBackoff};
#[cfg(feature = "kaneo")]
pub use kaneo::KaneoLeaseSource;
pub use kv::OpenBaoKvSource;
pub use kv_pool::OpenBaoKvPoolSource;
pub use openbao_jwt::OpenBaoJwtSource;
pub use openrouter::OpenRouterLeaseSource;
pub use pass_through::PassThroughSource;
