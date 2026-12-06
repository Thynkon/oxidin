use crate::types::{Key, Nonce};

pub(crate) struct CipherState {
    k: Key,
    n: Nonce,
}

impl CipherState {
    pub fn initialize_key(&self, k: Key) {}
}
