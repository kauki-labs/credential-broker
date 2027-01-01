//! STUB (red step): the real reloader lands in the next commit.
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use crate::{policy::Policy, source::SourceRegistry};

#[derive(Clone)]
pub struct PolicyHandle {
    current: Arc<RwLock<Arc<Policy>>>,
}

impl PolicyHandle {
    pub fn new(policy: Policy) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(policy))),
        }
    }

    pub fn load(&self) -> Arc<Policy> {
        self.current.read().expect("policy lock").clone()
    }

    pub fn store(&self, policy: Policy) {
        *self.current.write().expect("policy lock") = Arc::new(policy);
    }
}

pub fn spawn_reloader(
    _path: PathBuf,
    _handle: PolicyHandle,
    _sources: SourceRegistry,
    _poll: Option<Duration>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    Ok(tokio::spawn(std::future::pending()))
}
