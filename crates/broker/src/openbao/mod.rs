//! OpenBao HTTP client and KV v2 LeaseStore backend.
pub mod client;
pub mod lease_store;

pub use client::{read_secure_token_file, OpenBaoClient, OpenBaoClientError};
pub use lease_store::OpenBaoKvLeaseStore;
